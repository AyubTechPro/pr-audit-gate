import crypto from "node:crypto";
import type { Finding } from "@pr-audit-gate/shared";

interface ParsedTable {
  name: string;
  line: number;
  rawHeader: string;
  columns: Array<{ name: string; line: number; isForeignKey: boolean; isPrimaryOrUnique: boolean }>;
  indexedLeadingColumns: Set<string>;
}

function makeId(ruleId: string, file: string, line: number, extra: string): string {
  const digest = crypto
    .createHash("sha256")
    .update(`${ruleId}:${file}:${line}:${extra}`)
    .digest("hex")
    .slice(0, 10);
  return `${ruleId}-${digest}`;
}

function normalizeIdent(raw: string): string {
  const cleaned = raw.replace(/"/g, "").trim().toLowerCase();
  const parts = cleaned.split(".");
  return parts[parts.length - 1] ?? cleaned;
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

function stripSqlCommentsPreserveLines(sql: string): string {
  // Replace single-line -- comments and /* */ block comments with spaces while preserving newlines
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") {
        out += " ";
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out += sql[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      if (i < sql.length) {
        out += "  ";
        i += 2;
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function splitTopLevelCommas(body: string): Array<{ text: string; offset: number }> {
  const items: Array<{ text: string; offset: number }> = [];
  let depth = 0;
  let inSingleQuote = false;
  let start = 0;

  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i]!;
    if (ch === "'" && body[i - 1] !== "\\") {
      inSingleQuote = !inSingleQuote;
      continue;
    }
    if (inSingleQuote) {
      continue;
    }
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth = Math.max(0, depth - 1);
    } else if (ch === "," && depth === 0) {
      items.push({ text: body.slice(start, i), offset: start });
      start = i + 1;
    }
  }
  if (start < body.length) {
    items.push({ text: body.slice(start), offset: start });
  }
  return items;
}

function findMatchingParen(sql: string, openIndex: number): number {
  let depth = 0;
  let inSingleQuote = false;
  for (let i = openIndex; i < sql.length; i += 1) {
    const ch = sql[i]!;
    if (ch === "'" && sql[i - 1] !== "\\") {
      inSingleQuote = !inSingleQuote;
      continue;
    }
    if (inSingleQuote) {
      continue;
    }
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

const TENANT_COLUMNS = new Set(["tenant_id", "workspace_id", "organization_id", "org_id"]);

export function scanSqlFile(relativeFile: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const cleanSql = stripSqlCommentsPreserveLines(content);
  const rawLines = content.split(/\r?\n/);

  const tables = new Map<string, ParsedTable>();
  const rlsEnabledTables = new Set<string>();
  const rlsForcedTables = new Set<string>();

  // 1. Parse CREATE TABLE statements
  const createTableRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s*\(/gi;
  let tableMatch: RegExpExecArray | null;
  while ((tableMatch = createTableRegex.exec(cleanSql)) !== null) {
    const tableName = normalizeIdent(tableMatch[1] ?? "");
    const openParenIndex = tableMatch.index + tableMatch[0].length - 1;
    const closeParenIndex = findMatchingParen(cleanSql, openParenIndex);
    if (closeParenIndex === -1) {
      continue;
    }

    const tableLine = lineNumberAt(cleanSql, tableMatch.index);
    const body = cleanSql.slice(openParenIndex + 1, closeParenIndex);
    const bodyStart = openParenIndex + 1;
    const entries = splitTopLevelCommas(body);

    const parsed: ParsedTable = {
      name: tableName,
      line: tableLine,
      rawHeader: (rawLines[tableLine - 1] ?? "").trim(),
      columns: [],
      indexedLeadingColumns: new Set<string>()
    };

    for (const entry of entries) {
      const trimmed = entry.text.trim();
      if (!trimmed) {
        continue;
      }
      const entryLine = lineNumberAt(cleanSql, bodyStart + entry.offset + (entry.text.length - entry.text.trimStart().length));

      // Table-level PRIMARY KEY / UNIQUE constraints cover their leading column
      const pkOrUniqueMatch = /^(?:CONSTRAINT\s+[a-zA-Z0-9_"]+\s+)?(?:PRIMARY\s+KEY|UNIQUE)\s*\(([^)]+)\)/i.exec(trimmed);
      if (pkOrUniqueMatch) {
        const firstCol = normalizeIdent((pkOrUniqueMatch[1] ?? "").split(",")[0] ?? "");
        if (firstCol) {
          parsed.indexedLeadingColumns.add(firstCol);
        }
        continue;
      }

      // Table-level FOREIGN KEY (col) REFERENCES ...
      const tableFkMatch = /^(?:CONSTRAINT\s+[a-zA-Z0-9_"]+\s+)?FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES/i.exec(trimmed);
      if (tableFkMatch) {
        const fkCol = normalizeIdent((tableFkMatch[1] ?? "").split(",")[0] ?? "");
        const existing = parsed.columns.find((col) => col.name === fkCol);
        if (existing) {
          existing.isForeignKey = true;
        }
        continue;
      }

      if (/^(?:CONSTRAINT|CHECK|EXCLUDE)\b/i.test(trimmed)) {
        continue;
      }

      const colMatch = /^([a-zA-Z0-9_"]+)\s+(.+)$/is.exec(trimmed);
      if (!colMatch) {
        continue;
      }
      const colName = normalizeIdent(colMatch[1] ?? "");
      const colDef = colMatch[2] ?? "";
      const isPrimaryOrUnique = /\b(?:PRIMARY\s+KEY|UNIQUE)\b/i.test(colDef);
      const isForeignKey = /\bREFERENCES\b/i.test(colDef);
      if (isPrimaryOrUnique) {
        parsed.indexedLeadingColumns.add(colName);
      }
      parsed.columns.push({
        name: colName,
        line: entryLine,
        isForeignKey,
        isPrimaryOrUnique
      });
    }

    tables.set(tableName, parsed);
  }

  // 2. Parse ALTER TABLE ... ENABLE / FORCE ROW LEVEL SECURITY
  const enableRlsRegex = /ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
  let rlsMatch: RegExpExecArray | null;
  while ((rlsMatch = enableRlsRegex.exec(cleanSql)) !== null) {
    rlsEnabledTables.add(normalizeIdent(rlsMatch[1] ?? ""));
  }

  const forceRlsRegex = /ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY/gi;
  while ((rlsMatch = forceRlsRegex.exec(cleanSql)) !== null) {
    rlsForcedTables.add(normalizeIdent(rlsMatch[1] ?? ""));
  }

  // 3. Parse CREATE INDEX statements
  const indexRegex =
    /CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[a-zA-Z0-9_."]?\S*\s+ON\s+(?:ONLY\s+)?([a-zA-Z0-9_."]+)(?:\s+USING\s+[a-zA-Z0-9_]+)?\s*\(([^)]+)\)/gi;
  let idxMatch: RegExpExecArray | null;
  while ((idxMatch = indexRegex.exec(cleanSql)) !== null) {
    const tblName = normalizeIdent(idxMatch[1] ?? "");
    const colsRaw = (idxMatch[2] ?? "").split(",");
    const leadingRaw = (colsRaw[0] ?? "").trim().split(/\s+/)[0] ?? "";
    const leadingCol = normalizeIdent(leadingRaw);
    const tbl = tables.get(tblName);
    if (tbl && leadingCol) {
      tbl.indexedLeadingColumns.add(leadingCol);
    }
    // Also mark second column if composite index starts with tenant_id and covers FK right after
    if (tbl && colsRaw.length >= 2) {
      const secondRaw = (colsRaw[1] ?? "").trim().split(/\s+/)[0] ?? "";
      const secondCol = normalizeIdent(secondRaw);
      if (TENANT_COLUMNS.has(leadingCol) && secondCol) {
        tbl.indexedLeadingColumns.add(secondCol);
      }
    }
  }

  // 4. Evaluate RLS coverage and FK/tenant indexes for every parsed table
  for (const tbl of tables.values()) {
    const hasTenantCol = tbl.columns.some((col) => TENANT_COLUMNS.has(col.name));
    if (!rlsEnabledTables.has(tbl.name)) {
      findings.push({
        id: makeId("RLS-001", relativeFile, tbl.line, `enable:${tbl.name}`),
        ruleId: "RLS-001",
        cwe: "CWE-284",
        severity: "CRITICAL",
        engine: "sql-ddl",
        title: `Missing Row Level Security on table "${tbl.name}"`,
        description: `Table "${tbl.name}" does not execute ALTER TABLE ... ENABLE ROW LEVEL SECURITY.`,
        file: relativeFile,
        line: tbl.line,
        column: 1,
        codeSnippet: tbl.rawHeader.slice(0, 240),
        exploitProof: `Any database role with SELECT/INSERT/UPDATE/DELETE grants on "${tbl.name}" can read and mutate all tenants' rows without restriction.`,
        remediationSummary: `Enable and force RLS on "${tbl.name}" and attach least-privilege tenant isolation policies bound to current_setting('app.current_tenant_id', true).`,
        suppressionBlocked: false
      });
    } else if (hasTenantCol && !rlsForcedTables.has(tbl.name)) {
      findings.push({
        id: makeId("RLS-001", relativeFile, tbl.line, `force:${tbl.name}`),
        ruleId: "RLS-001",
        cwe: "CWE-284",
        severity: "HIGH",
        engine: "sql-ddl",
        title: `Missing FORCE ROW LEVEL SECURITY on multi-tenant table "${tbl.name}"`,
        description: `Table "${tbl.name}" enables RLS but omits FORCE ROW LEVEL SECURITY, allowing table owners to bypass tenant policies.`,
        file: relativeFile,
        line: tbl.line,
        column: 1,
        codeSnippet: tbl.rawHeader.slice(0, 240),
        exploitProof: `Queries running under the table owner role silently bypass all RLS policies on "${tbl.name}".`,
        remediationSummary: `Add ALTER TABLE ${tbl.name} FORCE ROW LEVEL SECURITY; to enforce policies for table owners too.`,
        suppressionBlocked: false
      });
    }

    for (const col of tbl.columns) {
      const needsIndex = col.isForeignKey || TENANT_COLUMNS.has(col.name);
      if (needsIndex && !col.isPrimaryOrUnique && !tbl.indexedLeadingColumns.has(col.name)) {
        findings.push({
          id: makeId("PERF-001", relativeFile, col.line, `${tbl.name}.${col.name}`),
          ruleId: "PERF-001",
          cwe: "CWE-1050",
          severity: "MEDIUM",
          engine: "sql-ddl",
          title: `Missing index on ${col.isForeignKey ? "foreign key" : "tenant"} column "${tbl.name}.${col.name}"`,
          description: `Column "${col.name}" on table "${tbl.name}" is used for relational joins or RLS tenant filtering but has no B-tree index.`,
          file: relativeFile,
          line: col.line,
          column: 1,
          codeSnippet: (rawLines[col.line - 1] ?? "").trim().slice(0, 240),
          exploitProof: `Every RLS-filtered query or parent row deletion triggers a full sequential scan across "${tbl.name}", causing severe tail latency and lock contention under multi-tenant load.`,
          remediationSummary: `Add CREATE INDEX idx_${tbl.name}_${col.name} ON ${tbl.name} (${col.name}); in your migration.`,
          suppressionBlocked: false
        });
      }
    }
  }

  // 5. Detect permissive CREATE POLICY statements: USING (true) or WITH CHECK (true)
  const policyRegex = /CREATE\s+POLICY\s+[^;]+;/gi;
  let policyMatch: RegExpExecArray | null;
  while ((policyMatch = policyRegex.exec(cleanSql)) !== null) {
    const stmt = policyMatch[0];
    if (/\bUSING\s*\(\s*true\s*\)/i.test(stmt) || /\bWITH\s+CHECK\s*\(\s*true\s*\)/i.test(stmt)) {
      const line = lineNumberAt(cleanSql, policyMatch.index);
      findings.push({
        id: makeId("RLS-002", relativeFile, line, stmt.slice(0, 48)),
        ruleId: "RLS-002",
        cwe: "CWE-284",
        severity: "CRITICAL",
        engine: "sql-ddl",
        title: "Overly permissive PostgreSQL RLS policy (USING (true) / WITH CHECK (true))",
        description:
          "RLS policy evaluates unconditionally to TRUE, granting unrestricted cross-tenant read or write access.",
        file: relativeFile,
        line,
        column: 1,
        codeSnippet: stmt.replace(/\s+/g, " ").trim().slice(0, 240),
        exploitProof:
          "Any authenticated or anonymous role matching the policy can enumerate or overwrite records belonging to every tenant in the table.",
        remediationSummary:
          "Restrict both USING and WITH CHECK clauses to compare the row's tenant_id/workspace_id against current_setting('app.current_tenant_id', true)::uuid.",
        suppressionBlocked: false
      });
    }
  }

  // 6. Detect SECURITY DEFINER functions without explicit SET search_path
  const funcRegex = /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."]+)\s*\([^)]*\)[\s\S]*?(?:LANGUAGE\s+[a-zA-Z0-9_]+\s*;|\$\$[\s\S]*?\$\$[^;]*;)/gi;
  let funcMatch: RegExpExecArray | null;
  while ((funcMatch = funcRegex.exec(cleanSql)) !== null) {
    const stmt = funcMatch[0];
    const funcName = normalizeIdent(funcMatch[1] ?? "unknown_function");
    if (/\bSECURITY\s+DEFINER\b/i.test(stmt) && !/\bSET\s+search_path\s*(?:=|TO)\s*/i.test(stmt)) {
      const line = lineNumberAt(cleanSql, funcMatch.index);
      findings.push({
        id: makeId("RLS-003", relativeFile, line, funcName),
        ruleId: "RLS-003",
        cwe: "CWE-284",
        severity: "HIGH",
        engine: "sql-ddl",
        title: `Unsafe SECURITY DEFINER function "${funcName}" without SET search_path`,
        description: `Function "${funcName}" runs with definer privileges without pinning search_path, enabling search_path shadowing privilege escalation.`,
        file: relativeFile,
        line,
        column: 1,
        codeSnippet: (rawLines[line - 1] ?? "").trim().slice(0, 240),
        exploitProof:
          "A low-privilege caller can prepend a malicious schema to search_path and hijack unqualified function or operator lookups executed as the definer.",
        remediationSummary: `Add SET search_path = pg_catalog, public (or '') directly to CREATE FUNCTION ${funcName} ... SECURITY DEFINER.`,
        suppressionBlocked: false
      });
    }
  }

  return findings;
}
