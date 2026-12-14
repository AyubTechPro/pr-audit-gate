import type { Finding } from "@pr-audit-gate/shared";

export interface ScrubResult {
  redactedText: string;
  redactedCount: number;
}

const REDACTION_TOKEN = "[REDACTED_SECRET]";

const DIRECT_SECRET_REGEXES: RegExp[] = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  /\b(?:sk_live|sk_test|rk_live|rk_test|whsec)_[A-Za-z0-9]{12,}\b/g,
  /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bghp_[A-Za-z0-9]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bpostgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^\s"']+/gi
];

const BEARER_REGEX = /\b(Bearer\s+)(?!\[REDACTED_SECRET\])([A-Za-z0-9._~+/=-]{16,})/gi;

const QUOTED_ASSIGN_REGEX =
  /((?:SUPABASE_SERVICE_ROLE_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET_KEY|API_SECRET|JWT_SECRET|DATABASE_URL|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*["'])(?!\[REDACTED_SECRET\])([^"'\r\n]{8,})(["'])/gi;

const UNQUOTED_ASSIGN_REGEX =
  /((?:SUPABASE_SERVICE_ROLE_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET_KEY|API_SECRET|JWT_SECRET|DATABASE_URL|AWS_SECRET_ACCESS_KEY)\s*=\s*)(?!\[REDACTED_SECRET\]|["'])([^\s"'#;,]{8,})/gi;

export function scrubSecrets(input: string): ScrubResult {
  let redactedCount = 0;
  let output = input;

  for (const regex of DIRECT_SECRET_REGEXES) {
    output = output.replace(regex, () => {
      redactedCount += 1;
      return REDACTION_TOKEN;
    });
  }

  output = output.replace(BEARER_REGEX, (_match, prefix: string) => {
    redactedCount += 1;
    return `${prefix}${REDACTION_TOKEN}`;
  });

  output = output.replace(
    QUOTED_ASSIGN_REGEX,
    (_match, prefix: string, _secret: string, suffix: string) => {
      redactedCount += 1;
      return `${prefix}${REDACTION_TOKEN}${suffix}`;
    }
  );

  output = output.replace(UNQUOTED_ASSIGN_REGEX, (_match, prefix: string) => {
    redactedCount += 1;
    return `${prefix}${REDACTION_TOKEN}`;
  });

  return {
    redactedText: output,
    redactedCount
  };
}

export function scrubFinding(finding: Finding): { finding: Finding; redactedCount: number } {
  const titleRes = scrubSecrets(finding.title);
  const snippetRes = scrubSecrets(finding.codeSnippet);
  const descRes = scrubSecrets(finding.description);
  const proofRes = scrubSecrets(finding.exploitProof);
  const remSummaryRes = scrubSecrets(finding.remediationSummary);
  const diffRes = finding.remediationDiff ? scrubSecrets(finding.remediationDiff) : null;

  const total =
    titleRes.redactedCount +
    snippetRes.redactedCount +
    descRes.redactedCount +
    proofRes.redactedCount +
    remSummaryRes.redactedCount +
    (diffRes?.redactedCount ?? 0);

  return {
    finding: {
      ...finding,
      title: titleRes.redactedText,
      codeSnippet: snippetRes.redactedText,
      description: descRes.redactedText,
      exploitProof: proofRes.redactedText,
      remediationSummary: remSummaryRes.redactedText,
      ...(diffRes ? { remediationDiff: diffRes.redactedText } : {})
    },
    redactedCount: total
  };
}
