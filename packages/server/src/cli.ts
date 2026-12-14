#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { runFullAudit } from "./orchestrator.js";

interface CliArgs {
  targetPath: string;
  sarifOut?: string;
  markdownOut?: string;
  jsonOut?: string;
  skipRls: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const args = argv.slice(2);
  let targetPath = "";
  let sarifOut: string | undefined;
  let markdownOut: string | undefined;
  let jsonOut: string | undefined;
  let skipRls = false;

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i]!;
    if (token === "scan") {
      continue;
    }
    if (token === "--sarif" && args[i + 1]) {
      sarifOut = args[i + 1];
      i += 1;
      continue;
    }
    if (token === "--markdown" && args[i + 1]) {
      markdownOut = args[i + 1];
      i += 1;
      continue;
    }
    if (token === "--json" && args[i + 1]) {
      jsonOut = args[i + 1];
      i += 1;
      continue;
    }
    if (token === "--no-rls") {
      skipRls = true;
      continue;
    }
    if (!token.startsWith("--") && !targetPath) {
      targetPath = token;
    }
  }

  if (!targetPath) {
    process.stderr.write(
      "Usage: pr-audit-gate scan <target-dir> [--sarif audit-report.sarif.json] [--markdown audit-report.md] [--json report.json] [--no-rls]\n"
    );
    process.exit(2);
  }

  return { targetPath, sarifOut, markdownOut, jsonOut, skipRls };
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv);
  const report = await runFullAudit({
    targetPath: parsed.targetPath,
    databaseUrl: process.env.DATABASE_URL,
    skipRls: parsed.skipRls,
    providerMode: process.env.PROVIDER_MODE === "openai" ? "openai" : "deterministic",
    openaiApiKey: process.env.OPENAI_API_KEY,
    openaiModel: process.env.OPENAI_MODEL,
    openaiBaseUrl: process.env.OPENAI_BASE_URL
  });

  if (parsed.sarifOut) {
    fs.writeFileSync(path.resolve(parsed.sarifOut), JSON.stringify(report.sarif, null, 2), "utf8");
  }
  if (parsed.markdownOut) {
    fs.writeFileSync(path.resolve(parsed.markdownOut), report.markdownReport, "utf8");
  }
  if (parsed.jsonOut) {
    fs.writeFileSync(path.resolve(parsed.jsonOut), JSON.stringify(report, null, 2), "utf8");
  }

  const s = report.summary;
  process.stdout.write("\n====================================================================\n");
  process.stdout.write(`PR AUDIT GATE VERDICT: ${s.verdict} (exit ${s.exitCode})\n`);
  process.stdout.write(`Target: ${report.targetName} | Files: ${s.filesScanned} | Duration: ${s.scanDurationMs}ms\n`);
  process.stdout.write(
    `Findings: CRITICAL=${s.criticalCount} HIGH=${s.highCount} MEDIUM=${s.mediumCount} LOW=${s.lowCount} | Secrets Redacted=${s.secretsRedacted}\n`
  );
  if (report.rlsMatrix.executed) {
    process.stdout.write(
      `Live PG16 RLS Matrix (${report.rlsMatrix.postgresVersion}): ${s.rlsTablesIsolated}/${s.rlsTablesTotal} tables isolated\n`
    );
    for (const row of report.rlsMatrix.tables) {
      process.stdout.write(
        `  - [${row.status}] ${row.table} (rls=${row.rlsEnabled}, force=${row.forceRls}, anonBlocked=${row.anonSelectBlocked && row.anonInsertBlocked}, crossReadBlocked=${row.crossTenantSelectBlocked})\n`
      );
    }
  }
  process.stdout.write("--------------------------------------------------------------------\n");
  for (const f of report.findings) {
    process.stdout.write(
      `[${f.severity}] ${f.ruleId} (${f.cwe}) [${f.engine}] ${f.file}:${f.line} - ${f.title}\n`
    );
  }
  process.stdout.write("====================================================================\n\n");

  process.exit(s.exitCode);
}

main().catch((err) => {
  process.stderr.write(`PR Audit Gate CLI error: ${String(err)}\n`);
  process.exit(2);
});
