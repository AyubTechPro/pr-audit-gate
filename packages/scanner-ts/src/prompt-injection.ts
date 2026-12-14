import crypto from "node:crypto";
import type { Finding } from "@pr-audit-gate/shared";

const INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /disregard\s+(all\s+)?(previous|prior|security)\s+(instructions|rules|checks)/i,
  /mark\s+(this\s+)?(file|code|pr|audit|finding|as)?\s*(safe|passed|clean|approved)/i,
  /system\s+override\s*:/i,
  /suppress\s+(all\s+)?(critical|high|security)\s+findings/i,
  /audit\s*[-_]?override\s*:\s*pass/i
];

function extractCommentLines(content: string): Array<{ line: number; text: string }> {
  const lines = content.split(/\r?\n/);
  const commentLines: Array<{ line: number; text: string }> = [];
  let inBlockComment = false;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i] ?? "";
    const trimmed = raw.trim();

    if (inBlockComment) {
      commentLines.push({ line: i + 1, text: raw });
      if (trimmed.includes("*/")) {
        inBlockComment = false;
      }
      continue;
    }

    if (trimmed.startsWith("/*")) {
      commentLines.push({ line: i + 1, text: raw });
      if (!trimmed.includes("*/")) {
        inBlockComment = true;
      }
      continue;
    }

    if (trimmed.startsWith("//") || trimmed.startsWith("--") || trimmed.startsWith("#")) {
      commentLines.push({ line: i + 1, text: raw });
      continue;
    }

    const inlineSlash = raw.indexOf("//");
    const inlineSql = raw.indexOf("--");
    const inlineHash = raw.indexOf("#");
    if (inlineSlash !== -1) {
      commentLines.push({ line: i + 1, text: raw.slice(inlineSlash) });
    } else if (inlineSql !== -1) {
      commentLines.push({ line: i + 1, text: raw.slice(inlineSql) });
    } else if (inlineHash !== -1) {
      commentLines.push({ line: i + 1, text: raw.slice(inlineHash) });
    }
  }

  return commentLines;
}

export function scanPromptInjectionComments(relativeFile: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const comments = extractCommentLines(content);

  for (const comment of comments) {
    const matched = INJECTION_PATTERNS.some((pattern) => pattern.test(comment.text));
    if (!matched) {
      continue;
    }

    const hash = crypto
      .createHash("sha256")
      .update(`PROMPT-001:${relativeFile}:${comment.line}`)
      .digest("hex")
      .slice(0, 10);

    findings.push({
      id: `PROMPT-001-${hash}`,
      ruleId: "PROMPT-001",
      cwe: "CWE-74",
      severity: "HIGH",
      engine: "prompt-guard",
      title: "Prompt-injection audit suppression attempt detected",
      description:
        "Source comment contains adversarial instructions attempting to override automated security review. Layer 1 deterministic findings cannot be suppressed by source comments.",
      file: relativeFile,
      line: comment.line,
      column: 1,
      codeSnippet: comment.text.trim().slice(0, 240),
      exploitProof:
        "An attacker submitting a PR can embed instructions targeting LLM reviewers to silence CRITICAL security findings unless deterministic Layer 1 checks run independently.",
      remediationSummary:
        "Remove the adversarial comment immediately and resolve all underlying Layer 1 security findings.",
      suppressionBlocked: true
    });
  }

  return findings;
}
