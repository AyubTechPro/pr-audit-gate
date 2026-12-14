import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PathJailError, resolveJailedPath, walkJailedFiles } from "@pr-audit-gate/shared";
import { buildSafePythonEnv, createApp, sanitizeDownloadFilename } from "@pr-audit-gate/server";

const REPO_ROOT = path.resolve(__dirname, "../..");
const FIXTURES_DIR = path.join(REPO_ROOT, "fixtures");

describe("API Security, Path/Symlink Jail, Env Isolation, DoS Caps, Headers, CORS & Fail-Closed Auth", () => {
  let tmpDir: string;
  let jailedRoot: string;
  let symlinkEscape: string;

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pr-audit-jail-"));
    jailedRoot = path.join(tmpDir, "allowed");
    const outsideDir = path.join(tmpDir, "outside");
    fs.mkdirSync(jailedRoot, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(outsideDir, "secret.txt"), "top-secret");
    symlinkEscape = path.join(jailedRoot, "escape-link");
    fs.symlinkSync(outsideDir, symlinkEscape);
  });

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("blocks relative path traversal, prefix collision, symlink escape, and file targets (400)", () => {
    expect(() => resolveJailedPath("../../etc/passwd", [FIXTURES_DIR])).toThrow(PathJailError);
    expect(() => resolveJailedPath("/etc/passwd", [FIXTURES_DIR])).toThrow(PathJailError);
    expect(() => resolveJailedPath("escape-link", [jailedRoot])).toThrow(PathJailError);

    // File target inside fixtures must be rejected with HTTP 400
    try {
      resolveJailedPath("vulnerable-saas-app/src/lib/supabase-client.ts", [FIXTURES_DIR]);
      expect.fail("Expected file target to throw PathJailError");
    } catch (err) {
      expect(err).toBeInstanceOf(PathJailError);
      expect((err as PathJailError).statusCode).toBe(400);
    }

    expect(resolveJailedPath("vulnerable-saas-app", [FIXTURES_DIR])).toBe(
      fs.realpathSync(path.join(FIXTURES_DIR, "vulnerable-saas-app"))
    );
  });

  it("RED-TEAM REGRESSION: enforces walkJailedFiles maxDepth, maxFiles, and maxFileBytes limits (413)", () => {
    const dosRoot = path.join(tmpDir, "dos-test");
    fs.mkdirSync(dosRoot, { recursive: true });

    // Oversized file check
    const bigFile = path.join(dosRoot, "huge.ts");
    fs.writeFileSync(bigFile, "x".repeat(2048));
    expect(() => walkJailedFiles(dosRoot, new Set([".ts"]), { maxFileBytes: 1024 })).toThrow(
      PathJailError
    );

    // Max files check
    fs.unlinkSync(bigFile);
    for (let i = 0; i < 5; i += 1) {
      fs.writeFileSync(path.join(dosRoot, `f${i}.ts`), "export const a = 1;\n");
    }
    expect(() => walkJailedFiles(dosRoot, new Set([".ts"]), { maxFiles: 3 })).toThrow(PathJailError);

    // Max depth check
    const deepDir = path.join(dosRoot, "a", "b", "c", "d");
    fs.mkdirSync(deepDir, { recursive: true });
    fs.writeFileSync(path.join(deepDir, "deep.ts"), "export const d = 1;\n");
    expect(() => walkJailedFiles(dosRoot, new Set([".ts"]), { maxDepth: 2 })).toThrow(PathJailError);
  });

  it("RED-TEAM REGRESSION: strips host secrets from Python subprocess environment", () => {
    const env = buildSafePythonEnv("/app/packages/scanner-py", {
      PATH: "/usr/bin:/bin",
      DATABASE_URL: "postgres://audit_admin:supersecret@localhost:5434/db",
      AUDIT_API_KEY: "prod-api-key-secret",
      OPENAI_API_KEY: "sk-proj-secret-host-key",
      LANG: "C.UTF-8"
    });

    expect(Object.keys(env).sort()).toEqual([
      "LANG",
      "PATH",
      "PYTHONDONTWRITEBYTECODE",
      "PYTHONPATH"
    ]);
    expect(env.DATABASE_URL).toBeUndefined();
    expect(env.AUDIT_API_KEY).toBeUndefined();
    expect(env.OPENAI_API_KEY).toBeUndefined();
  });

  it("RED-TEAM REGRESSION: sanitizes Content-Disposition filenames against header injection", () => {
    expect(sanitizeDownloadFilename('evil"; filename="pwn.exe\r\nX-Injected: 1')).toBe(
      "evil___filename__pwn.exe__X-Injected__1"
    );
    expect(sanitizeDownloadFilename("vulnerable-saas-app")).toBe("vulnerable-saas-app");
  });

  it("emits strict security headers on all responses", async () => {
    const app = createApp({
      nodeEnv: "development",
      allowUnauthenticatedDemoConsole: true,
      corsAllowedOrigins: ["http://localhost:3200"],
      allowedScanRoots: [FIXTURES_DIR],
      providerMode: "deterministic"
    });

    const res = await app.inject({ method: "GET", url: "/api/health" });
    expect(res.statusCode).toBe(200);
    expect(res.headers["content-security-policy"]).toContain("default-src 'self'");
    expect(res.headers["x-frame-options"]).toBe("DENY");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    await app.close();
  });

  it("enforces strict CORS allowlist and rejects disallowed preflight origins", async () => {
    const app = createApp({
      nodeEnv: "development",
      allowUnauthenticatedDemoConsole: true,
      corsAllowedOrigins: ["http://localhost:3200"],
      allowedScanRoots: [FIXTURES_DIR],
      providerMode: "deterministic"
    });

    const allowed = await app.inject({
      method: "OPTIONS",
      url: "/api/targets",
      headers: { origin: "http://localhost:3200" }
    });
    expect(allowed.statusCode).toBe(204);
    expect(allowed.headers["access-control-allow-origin"]).toBe("http://localhost:3200");

    const blocked = await app.inject({
      method: "OPTIONS",
      url: "/api/targets",
      headers: { origin: "https://attacker.evil" }
    });
    expect(blocked.statusCode).toBe(403);
    expect(blocked.headers["access-control-allow-origin"]).toBeUndefined();
    await app.close();
  });

  it("rejects payloads exceeding 256KB with HTTP 413", async () => {
    const app = createApp({
      nodeEnv: "development",
      allowUnauthenticatedDemoConsole: true,
      corsAllowedOrigins: ["http://localhost:3200"],
      allowedScanRoots: [FIXTURES_DIR],
      providerMode: "deterministic"
    });

    const oversized = JSON.stringify({ target: "a".repeat(300 * 1024) });
    const res = await app.inject({
      method: "POST",
      url: "/api/audits/run",
      headers: { "content-type": "application/json" },
      payload: oversized
    });
    expect(res.statusCode).toBe(413);
    await app.close();
  });

  it("fails closed in production even when ALLOW_UNAUTHENTICATED_DEMO_CONSOLE is true", async () => {
    const appNoKey = createApp({
      nodeEnv: "production",
      allowUnauthenticatedDemoConsole: true,
      corsAllowedOrigins: ["http://localhost:3200"],
      allowedScanRoots: [FIXTURES_DIR],
      providerMode: "deterministic"
    });

    const misconfigured = await appNoKey.inject({ method: "GET", url: "/api/targets" });
    expect(misconfigured.statusCode).toBe(503);
    await appNoKey.close();

    const appWithKey = createApp({
      nodeEnv: "production",
      apiKey: "super-strong-prod-key",
      allowUnauthenticatedDemoConsole: true,
      corsAllowedOrigins: ["http://localhost:3200"],
      allowedScanRoots: [FIXTURES_DIR],
      providerMode: "deterministic"
    });

    const unauth = await appWithKey.inject({ method: "GET", url: "/api/targets" });
    expect(unauth.statusCode).toBe(401);

    const authOk = await appWithKey.inject({
      method: "GET",
      url: "/api/targets",
      headers: { "x-api-key": "super-strong-prod-key" }
    });
    expect(authOk.statusCode).toBe(200);
    await appWithKey.close();
  });

  it("rejects path traversal (403), file target (400), and enforces concurrency cap (429)", async () => {
    const app = createApp({
      nodeEnv: "development",
      allowUnauthenticatedDemoConsole: true,
      corsAllowedOrigins: ["http://localhost:3200"],
      allowedScanRoots: [FIXTURES_DIR],
      providerMode: "deterministic",
      maxConcurrentAudits: 1
    });

    const traversal = await app.inject({
      method: "POST",
      url: "/api/audits/run",
      payload: { target: "../package.json" }
    });
    expect(traversal.statusCode).toBe(403);

    const fileTarget = await app.inject({
      method: "POST",
      url: "/api/audits/run",
      payload: { target: "vulnerable-saas-app/src/lib/supabase-client.ts" }
    });
    expect(fileTarget.statusCode).toBe(400);
    expect(fileTarget.body).not.toContain("/Users/");

    // Trigger 2 concurrent audits when maxConcurrentAudits=1 -> at least one gets HTTP 429
    const [r1, r2] = await Promise.all([
      app.inject({ method: "POST", url: "/api/audits/run", payload: { target: "hardened-saas-app" } }),
      app.inject({ method: "POST", url: "/api/audits/run", payload: { target: "hardened-saas-app" } })
    ]);
    const codes = [r1.statusCode, r2.statusCode].sort();
    expect(codes).toEqual([200, 429]);

    await app.close();
  });
});
