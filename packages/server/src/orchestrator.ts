import crypto from "node:crypto";
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  FindingSchema,
  resolveJailedPath,
  type AuditReport,
  type AuditSummary,
  type Finding,
  type RlsMatrixReport,
  type Severity
} from "@pr-audit-gate/shared";
import { scanTypeScriptAndSqlDirectory } from "@pr-audit-gate/scanner-ts";
import {
  SandboxEscapeBlockedError,
  verifyPostgresRlsSandbox
} from "@pr-audit-gate/rls-verifier";
import {
  buildMarkdownReport,
  buildSarifReport,
  enrichFindingsWithPatches,
  scrubSecrets
} from "@pr-audit-gate/patch-engine";
import { z } from "zod";

const execFileAsync = promisify(execFile);

export interface AuditRunOptions {
  targetPath: string;
  targetName?: string;
  allowedRoots?: string[];
  databaseUrl?: string;
  skipRls?: boolean;
  providerMode?: "deterministic" | "openai";
  openaiApiKey?: string;
  openaiModel?: string;
  openaiBaseUrl?: string;
  pythonBin?: string;
  scannerPyDir?: string;
}

const PythonScannerOutputSchema = z.object({
  filesScanned: z.number().int().nonnegative(),
  findings: z.array(FindingSchema)
});

const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3
};

function findRepoRoot(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  let candidate = currentDir;
  for (let i = 0; i < 6; i += 1) {
    if (fs.existsSync(path.join(candidate, "packages", "scanner-py"))) {
      return candidate;
    }
    candidate = path.dirname(candidate);
  }
  return process.cwd();
}

function resolvePythonBinary(repoRoot: string, explicit?: string): string {
  if (explicit) {
    return explicit;
  }
  if (process.env.PYTHON_BIN) {
    return process.env.PYTHON_BIN;
  }
  const venvPy = path.join(repoRoot, "packages", "scanner-py", ".venv", "bin", "python");
  if (fs.existsSync(venvPy)) {
    return venvPy;
  }
  const rootVenvPy = path.join(repoRoot, ".venv", "bin", "python");
  if (fs.existsSync(rootVenvPy)) {
    return rootVenvPy;
  }
  return "python3";
}

/**
 * Constructs a strict allowlisted environment for the isolated Python AST subprocess.
 * Host credentials (DATABASE_URL, AUDIT_API_KEY, OPENAI_API_KEY) are never inherited.
 */
export function buildSafePythonEnv(
  scannerDir: string,
  hostEnv: NodeJS.ProcessEnv = process.env
): Record<string, string> {
  return {
    PATH: hostEnv.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    PYTHONPATH: scannerDir,
    PYTHONDONTWRITEBYTECODE: "1",
    LANG: hostEnv.LANG ?? "C.UTF-8"
  };
}

async function runPythonAstScanner(
  targetDir: string,
  repoRoot: string,
  explicitPyBin?: string,
  explicitScannerDir?: string
): Promise<{ filesScanned: number; findings: Finding[] }> {
  const scannerDir = explicitScannerDir ?? path.join(repoRoot, "packages", "scanner-py");
  const pythonBin = resolvePythonBinary(repoRoot, explicitPyBin);

  const { stdout } = await execFileAsync(
    pythonBin,
    ["-m", "scanner_py.cli", "--", targetDir],
    {
      cwd: scannerDir,
      timeout: 15000,
      maxBuffer: 4 * 1024 * 1024,
      env: buildSafePythonEnv(scannerDir)
    }
  );

  const parsed: unknown = JSON.parse(stdout);
  const validated = PythonScannerOutputSchema.safeParse(parsed);
  if (!validated.success) {
    throw new Error(`Python AST scanner output failed validation: ${validated.error.message}`);
  }
  return validated.data;
}

export async function runFullAudit(options: AuditRunOptions): Promise<AuditReport> {
  const startedAt = Date.now();
  const repoRoot = findRepoRoot();
  const providerMode = options.providerMode ?? "deterministic";

  const resolvedTarget =
    options.allowedRoots && options.allowedRoots.length > 0
      ? resolveJailedPath(options.targetPath, options.allowedRoots)
      : fs.realpathSync(path.resolve(options.targetPath));

  const targetName = options.targetName ?? path.basename(resolvedTarget);

  // Layer 1A: TypeScript / Next.js / SQL static AST scan
  const tsSqlResult = scanTypeScriptAndSqlDirectory(resolvedTarget);

  // Layer 1B: Python 3.12 native AST scan (zero code execution, allowlisted env)
  const pyResult = await runPythonAstScanner(
    resolvedTarget,
    repoRoot,
    options.pythonBin,
    options.scannerPyDir
  );

  // Layer 1C: Live PostgreSQL 16 ephemeral RLS sandbox verification
  let rlsMatrix: RlsMatrixReport;
  let rlsFindings: Finding[] = [];
  let extraRedactions = 0;

  if (!options.skipRls && options.databaseUrl) {
    try {
      const rlsResult = await verifyPostgresRlsSandbox({
        targetDir: resolvedTarget,
        databaseUrl: options.databaseUrl,
        statementTimeoutMs: 2000
      });
      rlsMatrix = rlsResult.matrix;
      rlsFindings = rlsResult.findings;
    } catch (err) {
      if (err instanceof SandboxEscapeBlockedError) {
        const scrubbedMsg = scrubSecrets(err.message);
        extraRedactions += scrubbedMsg.redactedCount;
        const hash = crypto
          .createHash("sha256")
          .update(`RLS-SANDBOX-001:${err.file}:${err.rule}`)
          .digest("hex")
          .slice(0, 10);
        rlsFindings = [
          {
            id: `RLS-SANDBOX-001-${hash}`,
            ruleId: "RLS-SANDBOX-001",
            cwe: "CWE-284",
            severity: "CRITICAL",
            engine: "pg16-rls",
            title: `Blocked SQL migration sandbox escape attempt (${err.rule})`,
            description: scrubbedMsg.redactedText,
            file: err.file,
            line: 1,
            column: 1,
            codeSnippet: `BLOCKED DDL [${err.rule}] in ${err.file}`,
            exploitProof:
              "Untrusted SQL migration attempted a forbidden superuser, program execution, or schema escape statement and was terminated before execution.",
            remediationSummary:
              "Remove privileged DDL, COPY PROGRAM, role changes, or schema escape statements from application migrations.",
            suppressionBlocked: true
          }
        ];
        rlsMatrix = {
          executed: false,
          postgresVersion: "blocked",
          roleUsed: "rls_probe_role",
          statementTimeoutMs: 2000,
          migrationFiles: [err.file],
          tables: [],
          isolatedCount: 0,
          vulnerableCount: 1,
          durationMs: 0,
          error: scrubbedMsg.redactedText
        };
      } else {
        const rawMessage = err instanceof Error ? err.message : "PostgreSQL sandbox connection error";
        const scrubbedErr = scrubSecrets(rawMessage);
        extraRedactions += scrubbedErr.redactedCount;
        rlsMatrix = {
          executed: false,
          postgresVersion: "unavailable",
          roleUsed: "rls_probe_role",
          statementTimeoutMs: 2000,
          migrationFiles: [],
          tables: [],
          isolatedCount: 0,
          vulnerableCount: 0,
          durationMs: 0,
          error: scrubbedErr.redactedText
        };
      }
    }
  } else {
    rlsMatrix = {
      executed: false,
      postgresVersion: "skipped",
      roleUsed: "rls_probe_role",
      statementTimeoutMs: 2000,
      migrationFiles: [],
      tables: [],
      isolatedCount: 0,
      vulnerableCount: 0,
      durationMs: 0
    };
  }

  // Scrub rlsMatrix error & table details before serialization
  if (rlsMatrix.error) {
    const res = scrubSecrets(rlsMatrix.error);
    rlsMatrix = { ...rlsMatrix, error: res.redactedText };
    extraRedactions += res.redactedCount;
  }
  rlsMatrix = {
    ...rlsMatrix,
    tables: rlsMatrix.tables.map((tbl) => {
      const res = scrubSecrets(tbl.details);
      extraRedactions += res.redactedCount;
      return { ...tbl, details: res.redactedText };
    })
  };

  // Combine and deterministically order Layer 1 findings (prompt-injection comments NEVER suppress findings)
  const combinedRaw: Finding[] = [
    ...tsSqlResult.findings,
    ...pyResult.findings,
    ...rlsFindings
  ].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  // Layer 2: Pre-LLM Secret Scrubber + Grounded Patch Synthesizer
  const { findings, secretsRedacted } = await enrichFindingsWithPatches(combinedRaw, {
    providerMode,
    openaiApiKey: options.openaiApiKey,
    openaiModel: options.openaiModel,
    openaiBaseUrl: options.openaiBaseUrl,
    timeoutMs: 5000
  });

  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const mediumCount = findings.filter((f) => f.severity === "MEDIUM").length;
  const lowCount = findings.filter((f) => f.severity === "LOW").length;

  const isBlocked = criticalCount > 0 || highCount > 0 || rlsMatrix.vulnerableCount > 0;
  const summary: AuditSummary = {
    verdict: isBlocked ? "BLOCKED" : "PASSED",
    exitCode: isBlocked ? 1 : 0,
    totalFindings: findings.length,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    secretsRedacted: secretsRedacted + extraRedactions,
    filesScanned: tsSqlResult.filesScanned + pyResult.filesScanned,
    rlsTablesIsolated: rlsMatrix.isolatedCount,
    rlsTablesTotal: rlsMatrix.tables.length,
    scanDurationMs: Math.max(1, Date.now() - startedAt),
    providerMode
  };

  const sarif = buildSarifReport(findings);
  const markdownReport = buildMarkdownReport(targetName, summary, rlsMatrix, findings);

  return {
    auditId: `aud_${crypto.randomBytes(6).toString("hex")}`,
    targetName,
    targetPath: targetName,
    timestamp: new Date().toISOString(),
    summary,
    rlsMatrix,
    findings,
    sarif,
    markdownReport
  };
}
