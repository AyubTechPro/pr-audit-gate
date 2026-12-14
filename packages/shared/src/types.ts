import { z } from "zod";

export const SeveritySchema = z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const EngineSchema = z.enum([
  "ts-ast",
  "sql-ddl",
  "py-ast",
  "pg16-rls",
  "prompt-guard"
]);
export type Engine = z.infer<typeof EngineSchema>;

export const FindingSchema = z.object({
  id: z.string(),
  ruleId: z.string(),
  cwe: z.string(),
  severity: SeveritySchema,
  engine: EngineSchema,
  title: z.string(),
  description: z.string(),
  file: z.string(),
  line: z.number().int().positive(),
  column: z.number().int().positive().default(1),
  codeSnippet: z.string(),
  exploitProof: z.string(),
  remediationSummary: z.string(),
  remediationDiff: z.string().optional(),
  suppressionBlocked: z.boolean().default(false)
});
export type Finding = z.infer<typeof FindingSchema>;

export const TableRlsResultSchema = z.object({
  table: z.string(),
  tenantColumn: z.string().nullable(),
  rlsEnabled: z.boolean(),
  forceRls: z.boolean(),
  anonSelectBlocked: z.boolean(),
  anonInsertBlocked: z.boolean(),
  crossTenantSelectBlocked: z.boolean(),
  crossTenantInsertBlocked: z.boolean(),
  crossTenantUpdateBlocked: z.boolean(),
  crossTenantDeleteBlocked: z.boolean(),
  leakedRowCount: z.number().int().nonnegative(),
  status: z.enum(["ISOLATED", "VULNERABLE", "ERROR"]),
  details: z.string()
});
export type TableRlsResult = z.infer<typeof TableRlsResultSchema>;

export const RlsMatrixReportSchema = z.object({
  executed: z.boolean(),
  postgresVersion: z.string(),
  roleUsed: z.string(),
  statementTimeoutMs: z.number().int().positive(),
  migrationFiles: z.array(z.string()),
  tables: z.array(TableRlsResultSchema),
  isolatedCount: z.number().int().nonnegative(),
  vulnerableCount: z.number().int().nonnegative(),
  durationMs: z.number().nonnegative(),
  error: z.string().optional()
});
export type RlsMatrixReport = z.infer<typeof RlsMatrixReportSchema>;

export const AuditSummarySchema = z.object({
  verdict: z.enum(["BLOCKED", "PASSED"]),
  exitCode: z.number().int(),
  totalFindings: z.number().int().nonnegative(),
  criticalCount: z.number().int().nonnegative(),
  highCount: z.number().int().nonnegative(),
  mediumCount: z.number().int().nonnegative(),
  lowCount: z.number().int().nonnegative(),
  secretsRedacted: z.number().int().nonnegative(),
  filesScanned: z.number().int().nonnegative(),
  rlsTablesIsolated: z.number().int().nonnegative(),
  rlsTablesTotal: z.number().int().nonnegative(),
  scanDurationMs: z.number().nonnegative(),
  providerMode: z.enum(["deterministic", "openai"])
});
export type AuditSummary = z.infer<typeof AuditSummarySchema>;

export const AuditReportSchema = z.object({
  auditId: z.string(),
  targetName: z.string(),
  targetPath: z.string(),
  timestamp: z.string(),
  summary: AuditSummarySchema,
  rlsMatrix: RlsMatrixReportSchema,
  findings: z.array(FindingSchema),
  sarif: z.record(z.unknown()),
  markdownReport: z.string()
});
export type AuditReport = z.infer<typeof AuditReportSchema>;

export const SynthesizedPatchSchema = z.object({
  findingId: z.string(),
  summary: z.string().min(10).max(600),
  unifiedDiff: z.string().min(10).max(8000),
  confidence: z.enum(["HIGH", "MEDIUM"])
});
export type SynthesizedPatch = z.infer<typeof SynthesizedPatchSchema>;
