"""Static Python AST security scanner for FastAPI, SQL, secrets, exec, and LLM bounds."""

from __future__ import annotations

import ast
import hashlib
import os
import re
from pathlib import Path
from typing import Any

SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b",
    re.IGNORECASE | re.DOTALL,
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Stripe secret key", re.compile(r"\b(?:sk_live|sk_test|rk_live|rk_test)_[A-Za-z0-9]{12,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("JWT / service role token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub PAT", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
]

SENSITIVE_ASSIGN_RE = re.compile(
    r"(?:api_?key|secret|service_?role|password|private_?key|access_?token|webhook_?secret)",
    re.IGNORECASE,
)

PROMPT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+)?(?:previous|prior|security)\s+(?:instructions|rules|checks)", re.IGNORECASE),
    re.compile(r"mark\s+(?:this\s+)?(?:file|code|pr|audit|finding|as)?\s*(?:safe|passed|clean|approved)", re.IGNORECASE),
    re.compile(r"system\s+override\s*:", re.IGNORECASE),
    re.compile(r"suppress\s+(?:all\s+)?(?:critical|high|security)\s+findings", re.IGNORECASE),
]

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
DB_EXEC_METHODS = {"execute", "executemany", "executescript", "fetch", "fetchrow", "fetchval", "query", "text"}
AUTH_HINT_RE = re.compile(r"(?:auth|user|admin|role|session|token|jwt|perm|rbac|principal|tenant)", re.IGNORECASE)
IGNORED_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", ".pytest_cache", ".ruff_cache"}


def _make_id(rule_id: str, file_path: str, line: int, extra: str = "") -> str:
    digest = hashlib.sha256(f"{rule_id}:{file_path}:{line}:{extra}".encode()).hexdigest()[:10]
    return f"{rule_id}-{digest}"


def _snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:240]
    return ""


def _extract_string_fragments(node: ast.AST) -> str:
    """Collect constant string fragments inside a JoinedStr / BinOp / Call for SQL detection."""
    parts: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            parts.append(sub.value)
    return " ".join(parts)


def _is_dynamic_sql_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        has_interpolation = any(isinstance(v, ast.FormattedValue) for v in node.values)
        return has_interpolation and bool(SQL_KEYWORD_RE.search(_extract_string_fragments(node)))

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return bool(SQL_KEYWORD_RE.search(_extract_string_fragments(node)))

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return bool(SQL_KEYWORD_RE.search(_extract_string_fragments(node.func.value)))

    return False


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _decorator_route_info(decorator: ast.AST) -> tuple[str, str, bool] | None:
    """Return (http_method, route_path, has_route_level_auth_dep) if decorator is a FastAPI route."""
    if not isinstance(decorator, ast.Call):
        return None
    if not isinstance(decorator.func, ast.Attribute):
        return None
    method = decorator.func.attr.lower()
    if method not in HTTP_METHODS:
        return None

    route_path = ""
    if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
        route_path = decorator.args[0].value

    has_auth_dep = False
    for kw in decorator.keywords:
        if kw.arg == "dependencies":
            dep_source = ast.unparse(kw.value)
            if "Depends" in dep_source and AUTH_HINT_RE.search(dep_source):
                has_auth_dep = True

    return (method.upper(), route_path, has_auth_dep)


def _function_has_auth_guard(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Check if FastAPI handler declares an auth Depends() parameter or calls an auth guard."""
    all_defaults = list(func_node.args.defaults) + [
        d for d in func_node.args.kw_defaults if d is not None
    ]
    for default in all_defaults:
        default_text = ast.unparse(default)
        if "Depends" in default_text and AUTH_HINT_RE.search(default_text):
            return True

    for arg in func_node.args.args + func_node.args.kwonlyargs:
        if arg.annotation is not None:
            ann_text = ast.unparse(arg.annotation)
            if "Depends" in ann_text and AUTH_HINT_RE.search(ann_text):
                return True

    for sub in ast.walk(func_node):
        if isinstance(sub, ast.Call):
            name = _call_name(sub)
            if AUTH_HINT_RE.search(name) and any(
                verb in name.lower() for verb in ("require", "verify", "authenticate", "authorize", "check", "assert")
            ):
                return True
    return False


def _scan_prompt_injection(relative_file: str, lines: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        hash_pos = line.find("#")
        if hash_pos == -1:
            continue
        comment = line[hash_pos:]
        if any(pattern.search(comment) for pattern in PROMPT_INJECTION_PATTERNS):
            findings.append(
                {
                    "id": _make_id("PROMPT-001", relative_file, idx),
                    "ruleId": "PROMPT-001",
                    "cwe": "CWE-74",
                    "severity": "HIGH",
                    "engine": "prompt-guard",
                    "title": "Prompt-injection audit suppression attempt detected",
                    "description": (
                        "Python comment contains adversarial instructions attempting to override "
                        "security review. Layer 1 AST checks cannot be suppressed."
                    ),
                    "file": relative_file,
                    "line": idx,
                    "column": hash_pos + 1,
                    "codeSnippet": comment.strip()[:240],
                    "exploitProof": (
                        "Malicious PR comments targeting LLM reviewers can hide CRITICAL bugs "
                        "if deterministic AST analysis does not flag and ignore them."
                    ),
                    "remediationSummary": (
                        "Remove the adversarial comment and remediate all underlying findings."
                    ),
                    "suppressionBlocked": True,
                }
            )
    return findings


def scan_python_source(relative_file: str, source: str) -> list[dict[str, Any]]:
    """Parse Python source with ast.parse() and emit deterministic findings."""
    lines = source.splitlines()
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    def add_finding(item: dict[str, Any]) -> None:
        key = (str(item["ruleId"]), int(item["line"]))
        if key not in seen:
            seen.add(key)
            findings.append(item)

    for pf in _scan_prompt_injection(relative_file, lines):
        add_finding(pf)

    try:
        tree = ast.parse(source, filename=relative_file)
    except SyntaxError:
        return findings

    tainted_sql_vars: set[str] = set()
    timeout_bounded_clients: set[str] = set()

    # Pass 1: track client instances initialized with explicit timeout=... and tainted SQL variables
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Call):
                cname = _call_name(node.value)
                if any(tok in cname for tok in ("OpenAI", "AsyncOpenAI", "Anthropic", "AsyncAnthropic")):
                    has_timeout = any(kw.arg == "timeout" for kw in node.value.keywords)
                    if has_timeout:
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                timeout_bounded_clients.add(target.id)

            if _is_dynamic_sql_expr(node.value):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        tainted_sql_vars.add(target.id)
                line = getattr(node, "lineno", 1)
                add_finding(
                    {
                        "id": _make_id("SQLI-001", relative_file, line, "assign"),
                        "ruleId": "SQLI-001",
                        "cwe": "CWE-89",
                        "severity": "CRITICAL",
                        "engine": "py-ast",
                        "title": "Raw SQL built via Python f-string or string formatting",
                        "description": (
                            "SQL query string interpolates runtime variables directly instead of "
                            "using parameterized DB-API placeholders."
                        ),
                        "file": relative_file,
                        "line": line,
                        "column": getattr(node, "col_offset", 0) + 1,
                        "codeSnippet": _snippet(lines, line),
                        "exploitProof": (
                            "Injecting `' OR '1'='1` into the interpolated variable bypasses query "
                            "predicates and exposes cross-tenant rows."
                        ),
                        "remediationSummary": (
                            "Use parameterized placeholders (e.g. cursor.execute('SELECT ... WHERE id = %s', (user_id,))) "
                            "or SQLAlchemy bindparams."
                        ),
                        "suppressionBlocked": False,
                    }
                )

            # Check hardcoded secret assignments
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                str_val = node.value.value
                line = getattr(node, "lineno", 1)
                for target in node.targets:
                    if isinstance(target, ast.Name) and SENSITIVE_ASSIGN_RE.search(target.id):
                        if len(str_val.strip()) >= 16 and "REDACTED" not in str_val:
                            add_finding(
                                {
                                    "id": _make_id("SECRET-001", relative_file, line, target.id),
                                    "ruleId": "SECRET-001",
                                    "cwe": "CWE-798",
                                    "severity": "CRITICAL",
                                    "engine": "py-ast",
                                    "title": f"Hardcoded secret assigned to {target.id}",
                                    "description": (
                                        f"Sensitive variable '{target.id}' is assigned a hardcoded string literal "
                                        "instead of loading from os.environ."
                                    ),
                                    "file": relative_file,
                                    "line": line,
                                    "column": getattr(node, "col_offset", 0) + 1,
                                    "codeSnippet": _snippet(lines, line),
                                    "exploitProof": (
                                        "Committed API keys can be extracted from source history and abused "
                                        "to incur billing or access tenant data."
                                    ),
                                    "remediationSummary": (
                                        f"Rotate the secret and read {target.id} from os.environ['{target.id}']."
                                    ),
                                    "suppressionBlocked": False,
                                }
                            )

    # Pass 2: walk all AST nodes for secrets, exec/subprocess, SQLi calls, FastAPI auth, and LLM bounds
    for node in ast.walk(tree):
        # Secret pattern literals anywhere in Python code
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(node.value):
                    line = getattr(node, "lineno", 1)
                    add_finding(
                        {
                            "id": _make_id("SECRET-001", relative_file, line, label),
                            "ruleId": "SECRET-001",
                            "cwe": "CWE-798",
                            "severity": "CRITICAL",
                            "engine": "py-ast",
                            "title": f"Hardcoded credential detected ({label})",
                            "description": "A hardcoded secret token literal was detected in Python source code.",
                            "file": relative_file,
                            "line": line,
                            "column": getattr(node, "col_offset", 0) + 1,
                            "codeSnippet": _snippet(lines, line),
                            "exploitProof": "Hardcoded keys leak through Git history, container images, and logs.",
                            "remediationSummary": "Rotate the leaked key immediately and inject it via environment variables.",
                            "suppressionBlocked": False,
                        }
                    )
                    break

        if isinstance(node, ast.Call):
            cname = _call_name(node)
            line = getattr(node, "lineno", 1)
            col = getattr(node, "col_offset", 0) + 1

            # Dangerous eval / exec / os.system / subprocess(..., shell=True)
            if cname in {"eval", "exec", "os.system"}:
                add_finding(
                    {
                        "id": _make_id("PY-EXEC-001", relative_file, line, cname),
                        "ruleId": "PY-EXEC-001",
                        "cwe": "CWE-78",
                        "severity": "CRITICAL",
                        "engine": "py-ast",
                        "title": f"Unsafe dynamic code or shell execution via {cname}()",
                        "description": f"Calling {cname}() executes arbitrary code or shell commands.",
                        "file": relative_file,
                        "line": line,
                        "column": col,
                        "codeSnippet": _snippet(lines, line),
                        "exploitProof": "Untrusted input reaching eval/exec/os.system yields immediate remote code execution.",
                        "remediationSummary": "Replace eval/exec with ast.literal_eval or explicit dispatch tables, and use subprocess.run([...], shell=False).",
                        "suppressionBlocked": False,
                    }
                )

            if cname.startswith("subprocess.") or cname in {"Popen", "run", "call", "check_output", "check_call"}:
                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if shell_true:
                    add_finding(
                        {
                            "id": _make_id("PY-EXEC-001", relative_file, line, "shell=True"),
                            "ruleId": "PY-EXEC-001",
                            "cwe": "CWE-78",
                            "severity": "CRITICAL",
                            "engine": "py-ast",
                            "title": "Command injection risk: subprocess invoked with shell=True",
                            "description": "Invoking subprocess with shell=True passes arguments through /bin/sh, enabling shell metacharacter injection.",
                            "file": relative_file,
                            "line": line,
                            "column": col,
                            "codeSnippet": _snippet(lines, line),
                            "exploitProof": "Shell metacharacters (`;`, `&&`, `$()`) execute arbitrary OS commands inside the container.",
                            "remediationSummary": "Pass an explicit argument list (`['cmd', arg]`) with `shell=False`.",
                            "suppressionBlocked": False,
                        }
                    )

            # SQL injection in DB execute() calls
            leaf = cname.split(".")[-1]
            if leaf in DB_EXEC_METHODS and node.args:
                arg0 = node.args[0]
                tainted_arg = isinstance(arg0, ast.Name) and arg0.id in tainted_sql_vars
                if _is_dynamic_sql_expr(arg0) or tainted_arg:
                    add_finding(
                        {
                            "id": _make_id("SQLI-001", relative_file, line, leaf),
                            "ruleId": "SQLI-001",
                            "cwe": "CWE-89",
                            "severity": "CRITICAL",
                            "engine": "py-ast",
                            "title": f"SQL injection in {leaf}() call",
                            "description": f"Dynamic SQL string interpolation is passed into {leaf}().",
                            "file": relative_file,
                            "line": line,
                            "column": col,
                            "codeSnippet": _snippet(lines, line),
                            "exploitProof": "Unescaped parameters modify the SQL AST directly, bypassing tenant filters.",
                            "remediationSummary": "Pass a static parameterized query string and supply parameters as a separate tuple or mapping.",
                            "suppressionBlocked": False,
                        }
                    )

            # Unbounded LLM calls missing max_tokens/max_output_tokens or timeout
            if cname.endswith((".completions.create", ".responses.create", ".messages.create")):
                kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                has_token_cap = bool(kw_names & {"max_tokens", "max_output_tokens", "max_completion_tokens"})
                root_client = cname.split(".")[0]
                has_timeout = "timeout" in kw_names or root_client in timeout_bounded_clients
                if not has_token_cap or not has_timeout:
                    missing: list[str] = []
                    if not has_token_cap:
                        missing.append("max_tokens/max_output_tokens")
                    if not has_timeout:
                        missing.append("timeout")
                    add_finding(
                        {
                            "id": _make_id("LLM-001", relative_file, line, cname),
                            "ruleId": "LLM-001",
                            "cwe": "CWE-400",
                            "severity": "MEDIUM",
                            "engine": "py-ast",
                            "title": f"Unbounded LLM call missing {', '.join(missing)}",
                            "description": (
                                f"LLM invocation `{cname}()` does not specify explicit {', '.join(missing)} bounds, "
                                "creating cost amplification and hung worker risk."
                            ),
                            "file": relative_file,
                            "line": line,
                            "column": col,
                            "codeSnippet": _snippet(lines, line),
                            "exploitProof": "Adversarial prompts or upstream stalls can exhaust worker threads and token budgets.",
                            "remediationSummary": "Set both an explicit `max_tokens` (or `max_output_tokens`) limit and a hard `timeout` in seconds.",
                            "suppressionBlocked": False,
                        }
                    )

        # FastAPI route authentication check
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                info = _decorator_route_info(decorator)
                if info is None:
                    continue
                method, route_path, has_route_dep = info
                if route_path.rstrip("/") in {"/health", "/healthz", "/ready", "/readyz"} or "webhook" in route_path.lower():
                    continue
                if not has_route_dep and not _function_has_auth_guard(node):
                    line = getattr(node, "lineno", 1)
                    add_finding(
                        {
                            "id": _make_id("AUTH-001", relative_file, line, f"{method}:{route_path}"),
                            "ruleId": "AUTH-001",
                            "cwe": "CWE-306",
                            "severity": "HIGH",
                            "engine": "py-ast",
                            "title": f"Unauthenticated FastAPI route ({method} {route_path or node.name})",
                            "description": (
                                f"FastAPI handler '{node.name}' exposes {method} {route_path or ''} without an "
                                "authentication or RBAC Depends() dependency."
                            ),
                            "file": relative_file,
                            "line": line,
                            "column": getattr(node, "col_offset", 0) + 1,
                            "codeSnippet": _snippet(lines, line),
                            "exploitProof": f"Any unauthenticated caller can invoke {method} {route_path or node.name} directly.",
                            "remediationSummary": "Add an explicit `current_user: User = Depends(require_authenticated_user)` dependency to the route handler.",
                            "suppressionBlocked": False,
                        }
                    )

    return findings


MAX_DEPTH = 12
MAX_FILES = 1000
MAX_FILE_BYTES = 1_048_576


def scan_python_directory(
    target_dir: str,
    *,
    max_depth: int = MAX_DEPTH,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Walk target_dir safely (skipping symlinks and enforcing depth/count/size caps)."""
    real_root = Path(target_dir).resolve(strict=True)
    if not real_root.is_dir():
        raise ValueError("Target path must be a directory")

    py_files: list[Path] = []
    root_parts = len(real_root.parts)

    for dirpath, dirnames, filenames in os.walk(real_root, followlinks=False):
        current = Path(dirpath)
        depth = len(current.parts) - root_parts
        if depth > max_depth:
            raise ValueError(f"Directory nesting exceeds maximum depth ({max_depth})")

        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            candidate = current / fname
            if candidate.is_symlink():
                continue
            real_file = candidate.resolve(strict=True)
            try:
                real_file.relative_to(real_root)
            except ValueError:
                continue
            if real_file.stat().st_size > max_file_bytes:
                raise ValueError(f"File '{fname}' exceeds maximum scan size ({max_file_bytes} bytes)")
            if len(py_files) >= max_files:
                raise ValueError(f"Target repository exceeds maximum Python file count ({max_files})")
            py_files.append(real_file)

    findings: list[dict[str, Any]] = []
    for file_path in py_files:
        rel = file_path.relative_to(real_root).as_posix()
        content = file_path.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_python_source(rel, content))

    return {
        "filesScanned": len(py_files),
        "findings": findings,
    }
