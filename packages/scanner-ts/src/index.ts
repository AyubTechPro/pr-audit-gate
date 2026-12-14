import fs from "node:fs";
import path from "node:path";
import { walkJailedFiles, type Finding } from "@pr-audit-gate/shared";
import { scanTypeScriptFile } from "./ast-ts.js";
import { scanSqlFile } from "./sql-scanner.js";
import { scanPromptInjectionComments } from "./prompt-injection.js";

export interface TsSqlScanResult {
  filesScanned: number;
  findings: Finding[];
}

const TS_EXTENSIONS = new Set([".ts", ".tsx"]);
const SQL_EXTENSIONS = new Set([".sql"]);
const ALL_EXTENSIONS = new Set([".ts", ".tsx", ".sql"]);

export function scanTypeScriptAndSqlDirectory(targetDir: string): TsSqlScanResult {
  const realRoot = fs.realpathSync(path.resolve(targetDir));
  const files = walkJailedFiles(realRoot, ALL_EXTENSIONS);
  const findings: Finding[] = [];

  for (const absPath of files) {
    const relativePath = path.relative(realRoot, absPath).split(path.sep).join("/");
    const content = fs.readFileSync(absPath, "utf8");
    const ext = path.extname(absPath).toLowerCase();

    // Always scan for prompt-injection suppression attempts first (cannot suppress Layer 1 findings)
    findings.push(...scanPromptInjectionComments(relativePath, content));

    if (TS_EXTENSIONS.has(ext)) {
      findings.push(...scanTypeScriptFile(relativePath, content));
    } else if (SQL_EXTENSIONS.has(ext)) {
      findings.push(...scanSqlFile(relativePath, content));
    }
  }

  return {
    filesScanned: files.length,
    findings
  };
}

export { scanTypeScriptFile, scanSqlFile, scanPromptInjectionComments };
