import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import fastifyStatic from "@fastify/static";
import { Client } from "pg";
import { z } from "zod";
import { PathJailError, type AuditReport } from "@pr-audit-gate/shared";
import { SsrfValidationError } from "@pr-audit-gate/patch-engine";
import { runFullAudit } from "./orchestrator.js";

export interface ServerConfig {
  nodeEnv: string;
  databaseUrl?: string;
  apiKey?: string;
  allowUnauthenticatedDemoConsole: boolean;
  corsAllowedOrigins: string[];
  allowedScanRoots: string[];
  providerMode: "deterministic" | "openai";
  openaiApiKey?: string;
  openaiModel?: string;
  openaiBaseUrl?: string;
  webDistDir?: string;
  maxConcurrentAudits?: number;
}

const RunAuditBodySchema = z.object({
  target: z.string().min(1).max(256),
  providerMode: z.enum(["deterministic", "openai"]).optional()
});

function timingSafeTokenEquals(provided: string, expected: string): boolean {
  const providedHash = crypto.createHash("sha256").update(provided).digest();
  const expectedHash = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(providedHash, expectedHash);
}

export function sanitizeDownloadFilename(rawName: string): string {
  const cleaned = rawName.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "");
  return cleaned.length > 0 ? cleaned.slice(0, 64) : "audit";
}

function findRepoRoot(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  let candidate = currentDir;
  for (let i = 0; i < 6; i += 1) {
    if (fs.existsSync(path.join(candidate, "fixtures"))) {
      return candidate;
    }
    candidate = path.dirname(candidate);
  }
  return process.cwd();
}

export function loadServerConfigFromEnv(): ServerConfig {
  const repoRoot = findRepoRoot();
  const defaultFixtures = path.join(repoRoot, "fixtures");
  const defaultWebDist = path.join(repoRoot, "packages", "web", "dist");

  const allowedRootsRaw = process.env.ALLOWED_SCAN_ROOTS;
  const allowedScanRoots = allowedRootsRaw
    ? allowedRootsRaw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : [defaultFixtures];

  const corsRaw =
    process.env.CORS_ALLOWED_ORIGINS ?? "http://localhost:3200,http://127.0.0.1:3200";
  const corsAllowedOrigins = corsRaw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    nodeEnv: process.env.NODE_ENV ?? "development",
    databaseUrl: process.env.DATABASE_URL,
    apiKey: process.env.AUDIT_API_KEY,
    allowUnauthenticatedDemoConsole: process.env.ALLOW_UNAUTHENTICATED_DEMO_CONSOLE === "true",
    corsAllowedOrigins,
    allowedScanRoots,
    providerMode: process.env.PROVIDER_MODE === "openai" ? "openai" : "deterministic",
    openaiApiKey: process.env.OPENAI_API_KEY,
    openaiModel: process.env.OPENAI_MODEL,
    openaiBaseUrl: process.env.OPENAI_BASE_URL,
    webDistDir: fs.existsSync(defaultWebDist) ? defaultWebDist : undefined,
    maxConcurrentAudits: 2
  };
}

function listAvailableTargets(allowedScanRoots: string[]): Array<{ id: string; label: string; description: string }> {
  const targets: Array<{ id: string; label: string; description: string }> = [];
  const root = allowedScanRoots[0];
  if (!root || !fs.existsSync(root)) {
    return targets;
  }

  const entries = fs.readdirSync(root, { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.isSymbolicLink() || entry.name.startsWith(".")) {
      continue;
    }
    const label =
      entry.name === "vulnerable-saas-app"
        ? "vulnerable-saas-app (Next.js + FastAPI + Supabase SQL)"
        : entry.name === "hardened-saas-app"
          ? "hardened-saas-app (Reference Clean Baseline)"
          : entry.name;
    const description =
      entry.name === "vulnerable-saas-app"
        ? "Contains 8+ intentional CWE defects including missing RLS, USING(true), leaked service_role key, unverified Stripe webhook, SQLi, and prompt injection."
        : entry.name === "hardened-saas-app"
          ? "Reference clean SaaS baseline verifying 0 false positives and 100% live PostgreSQL 16 cross-tenant RLS isolation."
          : "Local fixture workspace inside jailed scan root.";
    targets.push({ id: entry.name, label, description });
  }

  return targets.sort((a, b) => {
    if (a.id === "vulnerable-saas-app") return -1;
    if (b.id === "vulnerable-saas-app") return 1;
    return a.id.localeCompare(b.id);
  });
}

async function checkPostgresHealth(databaseUrl?: string): Promise<boolean> {
  if (!databaseUrl) {
    return false;
  }
  const client = new Client({
    connectionString: databaseUrl,
    connectionTimeoutMillis: 1500
  });
  try {
    await client.connect();
    await client.query("SELECT 1");
    return true;
  } catch {
    return false;
  } finally {
    await client.end().catch(() => undefined);
  }
}

export function createApp(config: ServerConfig): FastifyInstance {
  const app = Fastify({
    logger: false,
    bodyLimit: 262144 // Strict 256KB body limit -> HTTP 413
  });

  const maxConcurrentAudits = Math.max(1, config.maxConcurrentAudits ?? 2);
  let activeAudits = 0;

  const auditStore = new Map<string, AuditReport>();
  const auditOrder: string[] = [];

  const saveAudit = (report: AuditReport): void => {
    auditStore.set(report.auditId, report);
    auditOrder.push(report.auditId);
    while (auditOrder.length > 25) {
      const oldest = auditOrder.shift();
      if (oldest) {
        auditStore.delete(oldest);
      }
    }
  };

  // Global security headers on every response
  app.addHook("onSend", async (_request, reply, payload) => {
    reply.header(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    );
    reply.header("X-Frame-Options", "DENY");
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "no-referrer");
    reply.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    return payload;
  });

  // Strict CORS allowlist enforcement
  app.addHook("onRequest", async (request, reply) => {
    const origin = request.headers.origin;
    if (origin) {
      if (config.corsAllowedOrigins.includes(origin)) {
        reply.header("Access-Control-Allow-Origin", origin);
        reply.header("Vary", "Origin");
        reply.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
        reply.header("Access-Control-Allow-Headers", "Content-Type,Authorization,X-API-Key");
      } else if (request.method === "OPTIONS") {
        return reply.code(403).send({ error: "Origin not allowed by CORS policy" });
      }
    }

    if (request.method === "OPTIONS") {
      return reply.code(204).send();
    }
  });

  // Explicit API-key auth guard (fails closed in NODE_ENV=production)
  const enforceApiAuth = async (request: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const isProduction = config.nodeEnv === "production";
    const demoBypassAllowed = !isProduction && config.allowUnauthenticatedDemoConsole;

    if (demoBypassAllowed) {
      return;
    }

    if (!config.apiKey || config.apiKey.trim().length === 0) {
      return reply.code(503).send({
        error: "Server authentication misconfigured: AUDIT_API_KEY is required"
      });
    }

    const headerKey =
      typeof request.headers["x-api-key"] === "string"
        ? request.headers["x-api-key"]
        : typeof request.headers.authorization === "string" &&
            request.headers.authorization.startsWith("Bearer ")
          ? request.headers.authorization.slice("Bearer ".length)
          : "";

    if (!headerKey || !timingSafeTokenEquals(headerKey, config.apiKey)) {
      return reply.code(401).send({ error: "Unauthorized: invalid or missing API key" });
    }
  };

  app.get("/api/health", async () => {
    const postgresConnected = await checkPostgresHealth(config.databaseUrl);
    const isProduction = config.nodeEnv === "production";
    const authMode =
      !isProduction && config.allowUnauthenticatedDemoConsole
        ? "demo-unauthenticated"
        : "api-key-required";

    return {
      status: "ok",
      postgresConnected,
      providerMode: config.providerMode,
      authMode,
      timestamp: new Date().toISOString()
    };
  });

  app.get("/api/targets", { preHandler: enforceApiAuth }, async () => {
    return {
      targets: listAvailableTargets(config.allowedScanRoots)
    };
  });

  app.post("/api/audits/run", { preHandler: enforceApiAuth }, async (request, reply) => {
    const parsed = RunAuditBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: "Invalid request payload",
        details: parsed.error.flatten()
      });
    }

    if (activeAudits >= maxConcurrentAudits) {
      reply.header("Retry-After", "2");
      return reply.code(429).send({
        error: "Too many concurrent audits in flight; please retry shortly"
      });
    }

    activeAudits += 1;
    try {
      const report = await runFullAudit({
        targetPath: parsed.data.target,
        allowedRoots: config.allowedScanRoots,
        databaseUrl: config.databaseUrl,
        providerMode: parsed.data.providerMode ?? config.providerMode,
        openaiApiKey: config.openaiApiKey,
        openaiModel: config.openaiModel,
        openaiBaseUrl: config.openaiBaseUrl
      });

      saveAudit(report);
      return reply.code(200).send(report);
    } catch (err) {
      if (err instanceof PathJailError) {
        return reply.code(err.statusCode).send({ error: err.message });
      }
      if (err instanceof SsrfValidationError) {
        return reply.code(400).send({ error: "Outbound provider endpoint blocked by SSRF policy" });
      }
      // Never reflect raw internal stack traces, filesystem paths, or DB errors on HTTP 500
      return reply.code(500).send({ error: "Internal audit execution error" });
    } finally {
      activeAudits = Math.max(0, activeAudits - 1);
    }
  });

  app.get<{ Params: { id: string } }>(
    "/api/audits/:id/sarif",
    { preHandler: enforceApiAuth },
    async (request, reply) => {
      const report = auditStore.get(request.params.id);
      if (!report) {
        return reply.code(404).send({ error: "Audit report not found" });
      }
      const safeName = sanitizeDownloadFilename(report.targetName);
      reply.header("Content-Type", "application/sarif+json; charset=utf-8");
      reply.header(
        "Content-Disposition",
        `attachment; filename="audit-report-${safeName}.sarif.json"`
      );
      return reply.send(JSON.stringify(report.sarif, null, 2));
    }
  );

  app.get<{ Params: { id: string } }>(
    "/api/audits/:id/json",
    { preHandler: enforceApiAuth },
    async (request, reply) => {
      const report = auditStore.get(request.params.id);
      if (!report) {
        return reply.code(404).send({ error: "Audit report not found" });
      }
      const safeName = sanitizeDownloadFilename(report.targetName);
      reply.header("Content-Type", "application/json; charset=utf-8");
      reply.header(
        "Content-Disposition",
        `attachment; filename="audit-report-${safeName}.json"`
      );
      return reply.send(JSON.stringify(report, null, 2));
    }
  );

  // Serve built React Live Audit Console when available
  if (config.webDistDir && fs.existsSync(config.webDistDir)) {
    app.register(fastifyStatic, {
      root: config.webDistDir,
      prefix: "/",
      index: "index.html"
    });
  }

  return app;
}
