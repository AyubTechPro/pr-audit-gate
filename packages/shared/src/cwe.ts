export interface RuleMetadata {
  ruleId: string;
  cwe: string;
  name: string;
  shortDescription: string;
  helpUri: string;
  defaultSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
}

export const RULE_CATALOG: Record<string, RuleMetadata> = {
  "SECRET-001": {
    ruleId: "SECRET-001",
    cwe: "CWE-798",
    name: "HardcodedSecretOrServiceKey",
    shortDescription: "Hardcoded secret, Supabase service_role key, or NEXT_PUBLIC private credential leak",
    helpUri: "https://cwe.mitre.org/data/definitions/798.html",
    defaultSeverity: "CRITICAL"
  },
  "WEBHOOK-001": {
    ruleId: "WEBHOOK-001",
    cwe: "CWE-345",
    name: "MissingWebhookSignatureVerification",
    shortDescription: "Webhook handler processes event payload without HMAC or Stripe signature verification",
    helpUri: "https://cwe.mitre.org/data/definitions/345.html",
    defaultSeverity: "CRITICAL"
  },
  "WEBHOOK-002": {
    ruleId: "WEBHOOK-002",
    cwe: "CWE-345",
    name: "MissingWebhookIdempotency",
    shortDescription: "Webhook handler mutates state without ON CONFLICT idempotency or event deduplication",
    helpUri: "https://cwe.mitre.org/data/definitions/345.html",
    defaultSeverity: "HIGH"
  },
  "SQLI-001": {
    ruleId: "SQLI-001",
    cwe: "CWE-89",
    name: "RawSqlStringInterpolation",
    shortDescription: "SQL query built via string interpolation, template literal, or f-string",
    helpUri: "https://cwe.mitre.org/data/definitions/89.html",
    defaultSeverity: "CRITICAL"
  },
  "AUTH-001": {
    ruleId: "AUTH-001",
    cwe: "CWE-306",
    name: "UnauthenticatedApiRoute",
    shortDescription: "API route handler lacks authentication or RBAC authorization guard",
    helpUri: "https://cwe.mitre.org/data/definitions/306.html",
    defaultSeverity: "HIGH"
  },
  "RLS-001": {
    ruleId: "RLS-001",
    cwe: "CWE-284",
    name: "MissingRowLevelSecurity",
    shortDescription: "Multi-tenant PostgreSQL table does not enable and force Row Level Security",
    helpUri: "https://cwe.mitre.org/data/definitions/284.html",
    defaultSeverity: "CRITICAL"
  },
  "RLS-002": {
    ruleId: "RLS-002",
    cwe: "CWE-284",
    name: "PermissiveRlsPolicy",
    shortDescription: "PostgreSQL RLS policy uses overly permissive USING (true) or WITH CHECK (true)",
    helpUri: "https://cwe.mitre.org/data/definitions/284.html",
    defaultSeverity: "CRITICAL"
  },
  "RLS-003": {
    ruleId: "RLS-003",
    cwe: "CWE-284",
    name: "UnsafeSecurityDefinerFunction",
    shortDescription: "SECURITY DEFINER SQL function omits fixed SET search_path",
    helpUri: "https://cwe.mitre.org/data/definitions/284.html",
    defaultSeverity: "HIGH"
  },
  "RLS-LIVE-001": {
    ruleId: "RLS-LIVE-001",
    cwe: "CWE-284",
    name: "LivePostgresRlsIsolationFailure",
    shortDescription: "Live PostgreSQL 16 cross-tenant probe confirmed data leakage or unauthorized write",
    helpUri: "https://cwe.mitre.org/data/definitions/284.html",
    defaultSeverity: "CRITICAL"
  },
  "RLS-SANDBOX-001": {
    ruleId: "RLS-SANDBOX-001",
    cwe: "CWE-284",
    name: "PostgresMigrationSandboxEscapeAttempt",
    shortDescription: "Untrusted SQL migration attempted forbidden superuser, program execution, or schema escape DDL",
    helpUri: "https://cwe.mitre.org/data/definitions/284.html",
    defaultSeverity: "CRITICAL"
  },
  "PERF-001": {
    ruleId: "PERF-001",
    cwe: "CWE-1050",
    name: "MissingTenantOrForeignKeyIndex",
    shortDescription: "Foreign key or tenant/workspace isolation column lacks a supporting B-tree index",
    helpUri: "https://cwe.mitre.org/data/definitions/1050.html",
    defaultSeverity: "MEDIUM"
  },
  "PROMPT-001": {
    ruleId: "PROMPT-001",
    cwe: "CWE-74",
    name: "PromptInjectionSuppressionAttempt",
    shortDescription: "Source comment attempts prompt injection to suppress security audit findings",
    helpUri: "https://cwe.mitre.org/data/definitions/74.html",
    defaultSeverity: "HIGH"
  },
  "PY-EXEC-001": {
    ruleId: "PY-EXEC-001",
    cwe: "CWE-78",
    name: "DangerousPythonExecution",
    shortDescription: "Unsafe eval(), exec(), or subprocess call with shell=True",
    helpUri: "https://cwe.mitre.org/data/definitions/78.html",
    defaultSeverity: "CRITICAL"
  },
  "LLM-001": {
    ruleId: "LLM-001",
    cwe: "CWE-400",
    name: "UnboundedLlmInvocation",
    shortDescription: "LLM client call omits explicit max_tokens or timeout bounds",
    helpUri: "https://cwe.mitre.org/data/definitions/400.html",
    defaultSeverity: "MEDIUM"
  }
};
