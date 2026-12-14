import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import { walkJailedFiles } from "@pr-audit-gate/shared";
import { runFullAudit } from "@pr-audit-gate/server";

const execFileAsync = promisify(execFile);

const DATABASE_URL =
  process.env.DATABASE_URL ??
  "postgres://audit_admin:audit_sandbox_pass@127.0.0.1:5434/pr_audit_sandbox";
const REPO_ROOT = path.resolve(__dirname, "../..");
const FIXTURES_DIR = path.join(REPO_ROOT, "fixtures");
const CLI_DIST = path.join(REPO_ROOT, "packages", "server", "dist", "cli.js");

describe("End-to-End Orchestrator (TS-AST + PY-AST + Live PG16 RLS + Layer 2)", () => {
  it("blocks vulnerable-saas-app (exitCode=1) with 100% defect class coverage and redacted secrets", async () => {
    const report = await runFullAudit({
      targetPath: "vulnerable-saas-app",
      allowedRoots: [FIXTURES_DIR],
      databaseUrl: DATABASE_URL,
      providerMode: "deterministic"
    });

    expect(report.summary.verdict).toBe("BLOCKED");
    expect(report.summary.exitCode).toBe(1);
    expect(report.summary.criticalCount).toBeGreaterThanOrEqual(7);
    expect(report.summary.highCount).toBeGreaterThanOrEqual(4);
    expect(report.summary.mediumCount).toBeGreaterThanOrEqual(2);
    expect(report.summary.secretsRedacted).toBeGreaterThanOrEqual(2);
    expect(report.summary.rlsTablesIsolated).toBe(1);
    expect(report.summary.rlsTablesTotal).toBe(3);

    const engines = new Set(report.findings.map((f) => f.engine));
    expect(engines.has("ts-ast")).toBe(true);
    expect(engines.has("sql-ddl")).toBe(true);
    expect(engines.has("py-ast")).toBe(true);
    expect(engines.has("pg16-rls")).toBe(true);
    expect(engines.has("prompt-guard")).toBe(true);

    // Ensure no raw leaked secret string appears anywhere in the serialized report or SARIF
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain("sk-proj-VulnerableDemoFixtureKey");
    expect(serialized).not.toContain("vulnerableFixtureSignature12345");
  });

  it("passes hardened-saas-app (exitCode=0) with 0 false positives and 3/3 live PG16 RLS tables isolated", async () => {
    const report = await runFullAudit({
      targetPath: "hardened-saas-app",
      allowedRoots: [FIXTURES_DIR],
      databaseUrl: DATABASE_URL,
      providerMode: "deterministic"
    });

    expect(report.summary.verdict).toBe("PASSED");
    expect(report.summary.exitCode).toBe(0);
    expect(report.summary.totalFindings).toBe(0);
    expect(report.summary.rlsTablesIsolated).toBe(3);
    expect(report.summary.rlsTablesTotal).toBe(3);
    expect(report.rlsMatrix.executed).toBe(true);
    expect(report.findings).toEqual([]);
  });

  it("CLI returns exit code 1 for vulnerable-saas-app and writes valid SARIF 2.1.0 file", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pr-audit-cli-"));
    const sarifPath = path.join(tmpDir, "audit-report.sarif.json");
    const mdPath = path.join(tmpDir, "audit-report.md");

    try {
      let exitCode = 0;
      let stdout = "";
      try {
        const res = await execFileAsync(
          process.execPath,
          [CLI_DIST, "scan", path.join(FIXTURES_DIR, "vulnerable-saas-app"), "--sarif", sarifPath, "--markdown", mdPath],
          { env: { ...process.env, DATABASE_URL } }
        );
        stdout = res.stdout;
      } catch (err) {
        const execErr = err as { code?: number; stdout?: string };
        exitCode = execErr.code ?? 1;
        stdout = execErr.stdout ?? "";
      }

      expect(exitCode).toBe(1);
      expect(stdout).toContain("PR AUDIT GATE VERDICT: BLOCKED (exit 1)");
      expect(fs.existsSync(sarifPath)).toBe(true);
      expect(fs.existsSync(mdPath)).toBe(true);

      const sarif = JSON.parse(fs.readFileSync(sarifPath, "utf8")) as { version: string; runs: unknown[] };
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs).toHaveLength(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("CLI returns exit code 0 for hardened-saas-app", async () => {
    const { stdout } = await execFileAsync(
      process.execPath,
      [CLI_DIST, "scan", path.join(FIXTURES_DIR, "hardened-saas-app")],
      { env: { ...process.env, DATABASE_URL } }
    );
    expect(stdout).toContain("PR AUDIT GATE VERDICT: PASSED (exit 0)");
  });

  it("walkJailedFiles ignores symlinked files pointing outside target root", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pr-audit-walk-"));
    const rootDir = path.join(tmpDir, "repo");
    const outsideFile = path.join(tmpDir, "outside.ts");
    fs.mkdirSync(rootDir, { recursive: true });
    fs.writeFileSync(outsideFile, "export const leaked = true;\n");
    fs.writeFileSync(path.join(rootDir, "inside.ts"), "export const ok = true;\n");
    fs.symlinkSync(outsideFile, path.join(rootDir, "link.ts"));

    try {
      const files = walkJailedFiles(rootDir, new Set([".ts"]));
      expect(files).toHaveLength(1);
      expect(files[0]).toContain("inside.ts");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
