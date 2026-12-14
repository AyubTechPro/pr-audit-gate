# PR Audit Gate

Deterministic AI codebase security, live PostgreSQL 16 Row Level Security (RLS), and production-readiness PR audit gate.

## Architecture

PR Audit Gate separates deterministic verification from patch synthesis into two strict layers:

1. **Layer 1: Zero-Hallucination Verification Engine**
   - **TypeScript / Next.js / SQL Static AST Scanner (`packages/scanner-ts`)**: Uses the official TypeScript Compiler API (`ts.createSourceFile`) and a deterministic SQL DDL parser without executing target code. Flags leaked `SUPABASE_SERVICE_ROLE_KEY` / `NEXT_PUBLIC_` credentials (`CWE-798`), missing Stripe/HMAC webhook verification and `ON CONFLICT` idempotency (`CWE-345`), raw SQL string interpolation (`CWE-89`), unauthenticated API routes (`CWE-306`), missing RLS / `USING (true)` policies / unpinned `SECURITY DEFINER` functions (`CWE-284`), missing FK or tenant indexes (`CWE-1050`), and adversarial prompt-injection suppression comments (`CWE-74`).
   - **Python 3.12 Native AST Scanner (`packages/scanner-py`)**: Parses `.py` files with Python's built-in `ast.parse()` without importing or executing target modules. Flags f-string SQL injection (`CWE-89`), unauthenticated FastAPI routes (`CWE-306`), `eval`/`exec`/`subprocess(..., shell=True)` (`CWE-78`), hardcoded API keys (`CWE-798`), unbounded LLM calls missing `max_tokens`/`timeout` (`CWE-400`), and prompt-injection comments (`CWE-74`).
   - **Live PostgreSQL 16 Ephemeral RLS Sandbox (`packages/rls-verifier`)**: Enforces a pre-execution SQL DDL/escape guard (blocking `COPY ... PROGRAM`, `DROP SCHEMA`, `CREATE EXTENSION`, `SET search_path`, and role DDL), revokes `CREATE` on `public`, executes untrusted migrations over a separate non-superuser `LOGIN` role (`rls_mig_<hex>`, `NOBYPASSRLS`, `statement_timeout = '2000ms'`) owning only an ephemeral schema, seeds synthetic `tenant_A` and `tenant_B` rows in FK topological order, and runs 6 real cross-tenant `SELECT`/`INSERT`/`UPDATE`/`DELETE` probes under `rls_probe_role` (`NOBYPASSRLS`).

2. **Layer 2: Grounded Secret Scrubber, Patch Synthesizer & SARIF 2.1.0 Exporter (`packages/patch-engine`)**
   - Masks all detected secrets with `[REDACTED_SECRET]` prior to any external model call or report output.
   - Supports `PROVIDER_MODE=deterministic` (zero external keys required for CI/local use) and `PROVIDER_MODE=openai` (OpenAI Structured Outputs JSON Schema with 5-second timeout, `redirect: "manual"`, strict HTTPS SSRF host allowlist, and Zod output validation).
   - Exports GitHub Code Scanning compatible **SARIF 2.1.0** (`audit-report.sarif.json`), PR Markdown reports, and merge-blocking CLI exit codes (`exit 1` on CRITICAL/HIGH/RLS failure, `exit 0` on clean baselines).

3. **Fastify API, CLI & Live React Audit Console (`packages/server`, `packages/web`)**
   - Enforces path-traversal and symlink containment (`path.resolve` + `fs.realpath`), strict security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`), strict CORS origin allowlisting, `256KB` payload limit (`HTTP 413`), constant-time API key verification (fail-closed in `NODE_ENV=production`), and graceful `SIGTERM`/`SIGINT` shutdown.

## Quickstart with Docker Compose

```bash
docker compose up --build -d
```

- Live Web Audit Console & API: `http://localhost:3200`
- Live PostgreSQL 16 RLS Sandbox: `localhost:5434`

## CLI Usage

```bash
# Vulnerable fixture (returns exit code 1 - BLOCKED)
DATABASE_URL=postgres://audit_admin:audit_sandbox_pass@127.0.0.1:5434/pr_audit_sandbox \
  node packages/server/dist/cli.js scan fixtures/vulnerable-saas-app --sarif audit-report.sarif.json

# Hardened fixture (returns exit code 0 - PASSED)
DATABASE_URL=postgres://audit_admin:audit_sandbox_pass@127.0.0.1:5434/pr_audit_sandbox \
  node packages/server/dist/cli.js scan fixtures/hardened-saas-app
```

## Verification Suite

```bash
npm run lint
npm run typecheck
ruff check packages/scanner-py
pytest -v packages/scanner-py/tests
npm run build
npm test
npm run test:e2e
```
