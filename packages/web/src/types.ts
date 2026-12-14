export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type Engine = "ts-ast" | "sql-ddl" | "py-ast" | "pg16-rls" | "prompt-guard";

export interface TargetOption {
  id: string;
  label: string;
  description: string;
}

export interface HealthResponse {
  status: string;
  postgresConnected: boolean;
  providerMode: "deterministic" | "openai";
  authMode: string;
  timestamp: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  cwe: string;
  severity: Severity;
  engine: Engine;
  title: string;
  description: string;
  file: string;
  line: number;
  column: number;
  codeSnippet: string;
  exploitProof: string;
  remediationSummary: string;
  remediationDiff?: string;
  suppressionBlocked: boolean;
}

export interface TableRlsResult {
  table: string;
  tenantColumn: string | null;
  rlsEnabled: boolean;
  forceRls: boolean;
  anonSelectBlocked: boolean;
  anonInsertBlocked: boolean;
  crossTenantSelectBlocked: boolean;
  crossTenantInsertBlocked: boolean;
  crossTenantUpdateBlocked: boolean;
  crossTenantDeleteBlocked: boolean;
  leakedRowCount: number;
  status: "ISOLATED" | "VULNERABLE" | "ERROR";
  details: string;
}

export interface RlsMatrixReport {
  executed: boolean;
  postgresVersion: string;
  roleUsed: string;
  statementTimeoutMs: number;
  migrationFiles: string[];
  tables: TableRlsResult[];
  isolatedCount: number;
  vulnerableCount: number;
  durationMs: number;
  error?: string;
}

export interface AuditSummary {
  verdict: "BLOCKED" | "PASSED";
  exitCode: number;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  secretsRedacted: number;
  filesScanned: number;
  rlsTablesIsolated: number;
  rlsTablesTotal: number;
  scanDurationMs: number;
  providerMode: "deterministic" | "openai";
}

export interface AuditReport {
  auditId: string;
  targetName: string;
  targetPath: string;
  timestamp: string;
  summary: AuditSummary;
  rlsMatrix: RlsMatrixReport;
  findings: Finding[];
  sarif: Record<string, unknown>;
  markdownReport: string;
}
