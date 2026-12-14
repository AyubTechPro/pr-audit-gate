import type { AuditSummary, Finding, RlsMatrixReport } from "@pr-audit-gate/shared";

export function buildMarkdownReport(
  targetName: string,
  summary: AuditSummary,
  rlsMatrix: RlsMatrixReport,
  findings: Finding[]
): string {
  const lines: string[] = [];

  lines.push(`# PR Audit Gate Report: ${targetName}`);
  lines.push("");
  lines.push(`- **Gate Verdict:** ${summary.verdict} (exit code \`${summary.exitCode}\`)`);
  lines.push(`- **Findings:** ${summary.criticalCount} CRITICAL, ${summary.highCount} HIGH, ${summary.mediumCount} MEDIUM, ${summary.lowCount} LOW`);
  lines.push(`- **Live PG16 RLS Isolation:** ${summary.rlsTablesIsolated}/${summary.rlsTablesTotal} tables isolated`);
  lines.push(`- **Secrets Redacted Pre-Egress:** ${summary.secretsRedacted}`);
  lines.push(`- **Scan Duration:** ${summary.scanDurationMs} ms (${summary.filesScanned} files scanned)`);
  lines.push("");

  if (rlsMatrix.tables.length > 0) {
    lines.push("## Live PostgreSQL 16 RLS Matrix");
    lines.push("");
    lines.push("| Table | RLS Enabled | Force RLS | Anon Blocked | Cross-Tenant Read | Cross-Tenant Write | Status |");
    lines.push("| --- | --- | --- | --- | --- | --- | --- |");
    for (const row of rlsMatrix.tables) {
      const writeBlocked =
        row.crossTenantInsertBlocked &&
        row.crossTenantUpdateBlocked &&
        row.crossTenantDeleteBlocked;
      lines.push(
        `| \`${row.table}\` | ${row.rlsEnabled ? "YES" : "NO"} | ${row.forceRls ? "YES" : "NO"} | ${row.anonSelectBlocked && row.anonInsertBlocked ? "BLOCKED" : "LEAK"} | ${row.crossTenantSelectBlocked ? "BLOCKED" : "LEAK"} | ${writeBlocked ? "BLOCKED" : "LEAK"} | **${row.status}** |`
      );
    }
    lines.push("");
  }

  lines.push("## Findings Ledger");
  lines.push("");
  if (findings.length === 0) {
    lines.push("No security, RLS, or production-readiness defects detected.");
  } else {
    lines.push("| Severity | Rule | CWE | Engine | Location | Title |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const f of findings) {
      lines.push(
        `| **${f.severity}** | \`${f.ruleId}\` | ${f.cwe} | \`${f.engine}\` | \`${f.file}:${f.line}\` | ${f.title} |`
      );
    }
  }
  lines.push("");

  return lines.join("\n");
}
