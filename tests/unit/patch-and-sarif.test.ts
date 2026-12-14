import { describe, expect, it } from "vitest";
import type { Finding } from "@pr-audit-gate/shared";
import {
  SsrfValidationError,
  assertPublicDnsResolution,
  buildDeterministicPatch,
  buildSarifReport,
  callOpenAiPatchSynthesizer,
  enrichFindingsWithPatches,
  isPrivateIpAddress,
  scrubFinding,
  scrubSecrets,
  validateOpenAiEndpoint
} from "@pr-audit-gate/patch-engine";

const FAKE_STRIPE_KEY = ["sk", "live", "51TestSecretValue000000000000"].join("_");
const FAKE_OPENAI_KEY = ["sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWxYz1234"].join("-");
const FAKE_ANTHROPIC_KEY = ["sk", "ant", "api03", "LeakedTitleToken1234567890"].join("-");

const SAMPLE_SECRET_FINDING: Finding = {
  id: "SECRET-001-abc123",
  ruleId: "SECRET-001",
  cwe: "CWE-798",
  severity: "CRITICAL",
  engine: "ts-ast",
  title: `Hardcoded credential ${FAKE_ANTHROPIC_KEY}`,
  description: `Found key ${FAKE_STRIPE_KEY} in code`,
  file: "src/lib/my file #1.ts",
  line: 10,
  column: 1,
  codeSnippet: `const OPENAI_API_KEY = "${FAKE_OPENAI_KEY}";`,
  exploitProof:
    "Token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.demoSig1234567890 leaks access",
  remediationSummary: "Rotate Authorization: Bearer superSecretBearerToken987654321 immediately",
  suppressionBlocked: false
};

describe("Layer 2 Pre-LLM Secret Scrubber, Strict SSRF & GitHub SARIF 2.1.0", () => {
  it("redacts Stripe, OpenAI, Anthropic, JWT, AWS, GitHub PAT, Slack, Bearer, unquoted env, and Postgres URLs", () => {
    const raw = [
      `stripe=${["sk", "live", "51SecretValue1234567890"].join("_")}`,
      `openai=${["sk", "proj", "SecretValue1234567890abcdef"].join("-")}`,
      `anthropic=${["sk", "ant", "api03", "SecretAnthropicValue1234567890"].join("-")}`,
      "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
      `aws=${["AKIA", "IOSFODNN7EXAMPLE"].join("")}`,
      `gh=${["github", "pat", "11ABCDEFG0123456789_abcdefghijklmnop"].join("_")}`,
      `slack=${["xoxb", "1234567890", "abcdefghijkl"].join("-")}`,
      "auth=Bearer myTopSecretBearerToken123456789",
      "SUPABASE_SERVICE_ROLE_KEY=unquotedSuperSecretValue123456",
      "db=postgres://admin:supersecret@db.internal:5432/prod"
    ].join("\n");

    const { redactedText, redactedCount } = scrubSecrets(raw);
    expect(redactedCount).toBe(10);
    expect(redactedText).not.toContain("sk_live_");
    expect(redactedText).not.toContain("sk-proj-");
    expect(redactedText).not.toContain("sk-ant-");
    expect(redactedText).not.toContain("eyJhbGci");
    expect(redactedText).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(redactedText).not.toContain("github_pat_");
    expect(redactedText).not.toContain("xoxb-");
    expect(redactedText).not.toContain("myTopSecretBearerToken");
    expect(redactedText).not.toContain("unquotedSuperSecretValue");
    expect(redactedText).not.toContain("supersecret");
  });

  it("RED-TEAM REGRESSION: scrubs title and remediationSummary in addition to codeSnippet/description/exploitProof", () => {
    const { finding, redactedCount } = scrubFinding(SAMPLE_SECRET_FINDING);
    expect(redactedCount).toBeGreaterThanOrEqual(5);
    expect(finding.title).not.toContain("sk-ant-api03");
    expect(finding.title).toContain("[REDACTED_SECRET]");
    expect(finding.remediationSummary).not.toContain("superSecretBearerToken");
    expect(finding.remediationSummary).toContain("[REDACTED_SECRET]");
  });

  it("RED-TEAM REGRESSION: blocks non-443 ports, private IPs, metadata DNS, and never swallows SsrfValidationError", async () => {
    expect(() => validateOpenAiEndpoint("http://api.openai.com/v1")).toThrow(SsrfValidationError);
    expect(() => validateOpenAiEndpoint("https://api.openai.com:8443/v1")).toThrow(SsrfValidationError);
    expect(() => validateOpenAiEndpoint("https://169.254.169.254/latest")).toThrow(SsrfValidationError);
    expect(() => validateOpenAiEndpoint("https://127.0.0.1/v1")).toThrow(SsrfValidationError);
    expect(() => validateOpenAiEndpoint("https://localhost/v1")).toThrow(SsrfValidationError);
    expect(() => validateOpenAiEndpoint("https://evil.example.com/v1")).toThrow(SsrfValidationError);
    expect(validateOpenAiEndpoint("https://api.openai.com/v1").hostname).toBe("api.openai.com");
    expect(validateOpenAiEndpoint("https://api.openai.com:443/v1").hostname).toBe("api.openai.com");

    // Private IP classification checks
    expect(isPrivateIpAddress("10.0.0.1")).toBe(true);
    expect(isPrivateIpAddress("172.16.5.10")).toBe(true);
    expect(isPrivateIpAddress("192.168.1.5")).toBe(true);
    expect(isPrivateIpAddress("169.254.169.254")).toBe(true);
    expect(isPrivateIpAddress("127.0.0.1")).toBe(true);
    expect(isPrivateIpAddress("::1")).toBe(true);
    expect(isPrivateIpAddress("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateIpAddress("104.18.7.192")).toBe(false);

    // DNS rebinding guard check
    await expect(
      assertPublicDnsResolution("api.openai.com", async () => [{ address: "169.254.169.254", family: 4 }])
    ).rejects.toThrow(SsrfValidationError);

    // enrichFindingsWithPatches must propagate SsrfValidationError rather than silently swallowing it
    await expect(
      enrichFindingsWithPatches([SAMPLE_SECRET_FINDING], {
        providerMode: "openai",
        openaiApiKey: "test-key",
        openaiBaseUrl: "https://evil.internal/v1"
      })
    ).rejects.toThrow(SsrfValidationError);
  });

  it("scrubs secrets before OpenAI egress, enforces redirect: manual, and validates JSON via Zod", async () => {
    let capturedBody = "";
    let capturedRedirect = "";

    const mockFetch: typeof fetch = async (_input, init) => {
      capturedBody = String(init?.body ?? "");
      capturedRedirect = String(init?.redirect ?? "");
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  findingId: SAMPLE_SECRET_FINDING.id,
                  summary: "Load credentials strictly from server environment variables.",
                  unifiedDiff:
                    "--- a/src/lib/supabase-client.ts\n+++ b/src/lib/supabase-client.ts\n@@ -10,1 +10,1 @@\n-const k = '[REDACTED_SECRET]';\n+const k = process.env.OPENAI_API_KEY;",
                  confidence: "HIGH"
                })
              }
            }
          ]
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const patch = await callOpenAiPatchSynthesizer(SAMPLE_SECRET_FINDING, {
      providerMode: "openai",
      openaiApiKey: "test-key",
      fetchImpl: mockFetch,
      dnsLookup: async () => [{ address: "104.18.7.192", family: 4 }]
    });

    expect(capturedRedirect).toBe("manual");
    expect(capturedBody).not.toContain("sk-proj-");
    expect(capturedBody).not.toContain("sk-ant-");
    expect(capturedBody).not.toContain("sk_live_");
    expect(capturedBody).not.toContain("eyJhbGci");
    expect(capturedBody).not.toContain("superSecretBearerToken");
    expect(capturedBody).toContain("[REDACTED_SECRET]");
    expect(patch.confidence).toBe("HIGH");
  });

  it("rejects HTTP 302 redirects from outbound OpenAI endpoint", async () => {
    const redirectFetch: typeof fetch = async () =>
      new Response(null, { status: 302, headers: { location: "http://169.254.169.254/" } });

    await expect(
      callOpenAiPatchSynthesizer(SAMPLE_SECRET_FINDING, {
        providerMode: "openai",
        openaiApiKey: "test-key",
        fetchImpl: redirectFetch,
        dnsLookup: async () => [{ address: "104.18.7.192", family: 4 }]
      })
    ).rejects.toThrow(SsrfValidationError);
  });

  it("RED-TEAM REGRESSION: emits GitHub Code Scanning compliant SARIF 2.1.0 with URI-encoding, help.text, fullDescription, and ruleIndex", async () => {
    const patch = buildDeterministicPatch(SAMPLE_SECRET_FINDING);
    expect(patch.unifiedDiff).toContain("--- a/src/lib/my file #1.ts");

    const { findings, secretsRedacted } = await enrichFindingsWithPatches([SAMPLE_SECRET_FINDING], {
      providerMode: "deterministic"
    });
    expect(secretsRedacted).toBeGreaterThanOrEqual(5);

    const sarif = buildSarifReport(findings) as {
      $schema: string;
      version: string;
      runs: Array<{
        tool: {
          driver: {
            name: string;
            rules: Array<{
              id: string;
              fullDescription: { text: string };
              help: { text: string };
            }>;
          };
        };
        results: Array<{
          ruleId: string;
          ruleIndex: number;
          level: string;
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
        }>;
      }>;
    };

    expect(sarif.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(sarif.version).toBe("2.1.0");
    const rule0 = sarif.runs[0]!.tool.driver.rules[0]!;
    const res0 = sarif.runs[0]!.results[0]!;
    expect(rule0.id).toBe("SECRET-001");
    expect(rule0.fullDescription.text.length).toBeGreaterThan(10);
    expect(rule0.help.text.length).toBeGreaterThan(10);
    expect(res0.ruleIndex).toBe(0);
    expect(res0.locations[0]!.physicalLocation.artifactLocation.uri).toBe("src/lib/my%20file%20%231.ts");
    expect(JSON.stringify(sarif)).not.toContain("sk-ant-");
    expect(JSON.stringify(sarif)).not.toContain("sk-proj-");
    expect(JSON.stringify(sarif)).not.toContain("superSecretBearerToken");
  });
});
