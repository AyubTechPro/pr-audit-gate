import { RULE_CATALOG, type Finding, type Severity } from "@pr-audit-gate/shared";

function severityToSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "CRITICAL" || severity === "HIGH") {
    return "error";
  }
  if (severity === "MEDIUM") {
    return "warning";
  }
  return "note";
}

function severityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case "CRITICAL":
      return "9.5";
    case "HIGH":
      return "8.0";
    case "MEDIUM":
      return "5.5";
    case "LOW":
      return "3.0";
  }
}

function encodeSarifUri(filePath: string): string {
  return filePath
    .replace(/\\/g, "/")
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
}

export function buildSarifReport(findings: Finding[], toolVersion = "1.0.0"): Record<string, unknown> {
  const usedRuleIds = Array.from(new Set(findings.map((f) => f.ruleId)));
  const ruleIndexMap = new Map<string, number>();
  usedRuleIds.forEach((id, idx) => ruleIndexMap.set(id, idx));

  const rules = usedRuleIds.map((ruleId) => {
    const meta = RULE_CATALOG[ruleId];
    const shortText = meta?.shortDescription ?? ruleId;
    const cwe = meta?.cwe ?? "CWE-284";
    return {
      id: ruleId,
      name: meta?.name ?? ruleId,
      shortDescription: {
        text: shortText
      },
      fullDescription: {
        text: `${shortText} (${cwe}). Enforced by PR Audit Gate deterministic Layer 1 verification.`
      },
      help: {
        text: `Remediate ${ruleId} (${cwe}): ${shortText}. Refer to ${meta?.helpUri ?? "https://cwe.mitre.org/"} for full weakness guidance.`
      },
      helpUri: meta?.helpUri ?? "https://cwe.mitre.org/",
      properties: {
        tags: ["security", cwe],
        "security-severity": severityToSecurityScore(meta?.defaultSeverity ?? "HIGH")
      }
    };
  });

  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: ruleIndexMap.get(f.ruleId) ?? 0,
    level: severityToSarifLevel(f.severity),
    message: {
      text: `${f.title} (${f.cwe}). ${f.description} Remediation: ${f.remediationSummary}`
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: encodeSarifUri(f.file)
          },
          region: {
            startLine: f.line,
            startColumn: f.column
          }
        }
      }
    ],
    partialFingerprints: {
      primaryLocationLineHash: f.id
    },
    properties: {
      cwe: f.cwe,
      severity: f.severity,
      engine: f.engine,
      suppressionBlocked: f.suppressionBlocked
    }
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "PR Audit Gate",
            version: toolVersion,
            informationUri: "https://github.com/AyubTechPro/pr-audit-gate",
            rules
          }
        },
        results
      }
    ]
  };
}
