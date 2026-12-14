import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Client } from "pg";
import {
  SandboxEscapeBlockedError,
  assertSafeMigrationSql,
  verifyPostgresRlsSandbox
} from "@pr-audit-gate/rls-verifier";
import { runFullAudit } from "@pr-audit-gate/server";

const DATABASE_URL =
  process.env.DATABASE_URL ??
  "postgres://audit_admin:audit_sandbox_pass@127.0.0.1:5434/pr_audit_sandbox";
const REPO_ROOT = path.resolve(__dirname, "../..");
const VULN_FIXTURE = path.join(REPO_ROOT, "fixtures", "vulnerable-saas-app");
const HARDENED_FIXTURE = path.join(REPO_ROOT, "fixtures", "hardened-saas-app");

function createTempSqlFixture(sqlContent: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pr-audit-sqlescape-"));
  const migDir = path.join(dir, "migrations");
  fs.mkdirSync(migDir, { recursive: true });
  fs.writeFileSync(path.join(migDir, "001_evil.sql"), sqlContent, "utf8");
  return dir;
}

describe("Live PostgreSQL 16 Ephemeral RLS Sandbox Verifier", () => {
  it("proves vulnerable-saas-app leaks billing_invoices (no RLS) and workspace_documents (USING true)", async () => {
    const { matrix, findings } = await verifyPostgresRlsSandbox({
      targetDir: VULN_FIXTURE,
      databaseUrl: DATABASE_URL,
      statementTimeoutMs: 2000
    });

    expect(matrix.executed).toBe(true);
    expect(matrix.postgresVersion).toMatch(/^16\./);
    expect(matrix.roleUsed).toBe("rls_probe_role");
    expect(matrix.statementTimeoutMs).toBe(2000);
    expect(matrix.tables).toHaveLength(3);

    const workspaces = matrix.tables.find((t) => t.table === "workspaces");
    const invoices = matrix.tables.find((t) => t.table === "billing_invoices");
    const docs = matrix.tables.find((t) => t.table === "workspace_documents");

    expect(workspaces?.status).toBe("ISOLATED");
    expect(invoices?.status).toBe("VULNERABLE");
    expect(invoices?.rlsEnabled).toBe(false);
    expect(invoices?.crossTenantSelectBlocked).toBe(false);
    expect(docs?.status).toBe("VULNERABLE");
    expect(docs?.rlsEnabled).toBe(true);
    expect(docs?.crossTenantSelectBlocked).toBe(false);
    expect(docs?.crossTenantUpdateBlocked).toBe(false);

    expect(matrix.isolatedCount).toBe(1);
    expect(matrix.vulnerableCount).toBe(2);
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.ruleId === "RLS-LIVE-001" && f.severity === "CRITICAL")).toBe(true);
  });

  it("proves hardened-saas-app achieves 3/3 ISOLATED tables with 0 live RLS findings", async () => {
    const { matrix, findings } = await verifyPostgresRlsSandbox({
      targetDir: HARDENED_FIXTURE,
      databaseUrl: DATABASE_URL,
      statementTimeoutMs: 2000
    });

    expect(matrix.executed).toBe(true);
    expect(matrix.tables).toHaveLength(3);
    expect(matrix.isolatedCount).toBe(3);
    expect(matrix.vulnerableCount).toBe(0);
    expect(findings).toEqual([]);

    for (const row of matrix.tables) {
      expect(row.rlsEnabled).toBe(true);
      expect(row.forceRls).toBe(true);
      expect(row.anonSelectBlocked).toBe(true);
      expect(row.anonInsertBlocked).toBe(true);
      expect(row.crossTenantSelectBlocked).toBe(true);
      expect(row.crossTenantInsertBlocked).toBe(true);
      expect(row.crossTenantUpdateBlocked).toBe(true);
      expect(row.crossTenantDeleteBlocked).toBe(true);
      expect(row.leakedRowCount).toBe(0);
    }
  });

  it("enforces least-privilege NOBYPASSRLS probe role and cleans up ephemeral schema & migration role", async () => {
    const uniquePrefix = "rls_cleanup_probe";
    await verifyPostgresRlsSandbox({
      targetDir: HARDENED_FIXTURE,
      databaseUrl: DATABASE_URL,
      statementTimeoutMs: 2000,
      schemaPrefix: uniquePrefix
    });

    const client = new Client({ connectionString: DATABASE_URL });
    await client.connect();
    try {
      const roleRes = await client.query<{ rolsuper: boolean; rolbypassrls: boolean }>(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'rls_probe_role'"
      );
      expect(roleRes.rows[0]?.rolsuper).toBe(false);
      expect(roleRes.rows[0]?.rolbypassrls).toBe(false);

      const leftoverSchemas = await client.query<{ nspname: string }>(
        "SELECT nspname FROM pg_namespace WHERE nspname LIKE $1",
        [`${uniquePrefix}_%`]
      );
      expect(leftoverSchemas.rows).toHaveLength(0);
    } finally {
      await client.end();
    }
  });

  it("RED-TEAM REGRESSION: strictly blocks COPY ... FROM PROGRAM OS command execution", async () => {
    const dir = createTempSqlFixture("CREATE TABLE t (x TEXT); COPY t FROM PROGRAM 'id';");
    try {
      expect(() => assertSafeMigrationSql("COPY t FROM PROGRAM 'id';", "001_evil.sql")).toThrow(
        SandboxEscapeBlockedError
      );
      await expect(
        verifyPostgresRlsSandbox({ targetDir: dir, databaseUrl: DATABASE_URL })
      ).rejects.toThrow(SandboxEscapeBlockedError);

      const report = await runFullAudit({
        targetPath: dir,
        databaseUrl: DATABASE_URL,
        providerMode: "deterministic"
      });
      expect(report.summary.verdict).toBe("BLOCKED");
      expect(report.summary.exitCode).toBe(1);
      expect(report.findings.some((f) => f.ruleId === "RLS-SANDBOX-001")).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("RED-TEAM REGRESSION: strictly blocks DROP SCHEMA public CASCADE, CREATE EXTENSION, and SET search_path = public", async () => {
    const payloads = [
      "DROP SCHEMA public CASCADE;",
      "CREATE EXTENSION dblink;",
      "SET search_path = public; CREATE TABLE hijack (id INT);",
      "ALTER ROLE rls_probe_role SUPERUSER BYPASSRLS;",
      "RESET ROLE;"
    ];

    for (const sql of payloads) {
      expect(() => assertSafeMigrationSql(sql, "001_evil.sql")).toThrow(SandboxEscapeBlockedError);
    }

    const dir = createTempSqlFixture("DROP SCHEMA public CASCADE;");
    try {
      await expect(
        verifyPostgresRlsSandbox({ targetDir: dir, databaseUrl: DATABASE_URL })
      ).rejects.toThrow(SandboxEscapeBlockedError);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("RED-TEAM REGRESSION: aborts pg_sleep(5) inside untrusted SQL migration via non-superuser statement_timeout", async () => {
    const dir = createTempSqlFixture("SELECT pg_sleep(5);");
    const started = Date.now();
    try {
      await expect(
        verifyPostgresRlsSandbox({
          targetDir: dir,
          databaseUrl: DATABASE_URL,
          statementTimeoutMs: 500
        })
      ).rejects.toThrow(/statement timeout/i);
      expect(Date.now() - started).toBeLessThan(3500);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
