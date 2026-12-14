import crypto from "node:crypto";
import ts from "typescript";
import type { Finding } from "@pr-audit-gate/shared";

const SECRET_LITERAL_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "Stripe live/test secret key", regex: /\b(?:sk_live|sk_test|rk_live|rk_test)_[A-Za-z0-9]{12,}\b/ },
  { label: "OpenAI API key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: "JWT / Supabase service role token", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { label: "AWS access key ID", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "GitHub personal access token", regex: /\bghp_[A-Za-z0-9]{20,}\b/ },
  { label: "Private key block", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ }
];

const SENSITIVE_VAR_NAME = /(service_?role|secret|api_?key|private_?key|access_?token|webhook_?secret)/i;
const NEXT_PUBLIC_SECRET_ENV = /\bNEXT_PUBLIC_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|API_KEY|STRIPE_SECRET|DB_PASSWORD)[A-Z0-9_]*\b/;
const SQL_KEYWORDS = /\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b/i;
const DB_EXEC_METHODS = new Set([
  "query",
  "execute",
  "raw",
  "$queryRawUnsafe",
  "$executeRawUnsafe",
  "unsafe"
]);
const AUTH_GUARD_IDENTIFIERS = new Set([
  "requireAuth",
  "requireAdmin",
  "requireRole",
  "authenticateRequest",
  "verifySession",
  "verifyJwt",
  "verifyToken",
  "getSession",
  "getServerSession",
  "getUser",
  "assertRole",
  "authorize"
]);
const WEBHOOK_VERIFY_IDENTIFIERS = new Set([
  "constructEvent",
  "constructEventAsync",
  "timingSafeEqual",
  "createHmac",
  "verifyWebhookSignature",
  "verifyStripeSignature"
]);
const HTTP_ROUTE_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

function makeId(ruleId: string, file: string, line: number, extra = ""): string {
  const digest = crypto
    .createHash("sha256")
    .update(`${ruleId}:${file}:${line}:${extra}`)
    .digest("hex")
    .slice(0, 10);
  return `${ruleId}-${digest}`;
}

function getLineCol(sourceFile: ts.SourceFile, pos: number): { line: number; column: number } {
  const lc = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function getSnippet(lines: string[], line: number): string {
  const start = Math.max(0, line - 1);
  return (lines[start] ?? "").trim().slice(0, 240);
}

function containsIdentifierCall(root: ts.Node, targetNames: Set<string>): boolean {
  let found = false;
  const visit = (node: ts.Node): void => {
    if (found) {
      return;
    }
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isIdentifier(expr) && targetNames.has(expr.text)) {
        found = true;
        return;
      }
      if (ts.isPropertyAccessExpression(expr) && targetNames.has(expr.name.text)) {
        found = true;
        return;
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(root);
  return found;
}

function containsIdempotencyPattern(root: ts.Node): boolean {
  let hasOnConflictSql = false;
  let hasUpsertCall = false;
  let hasOnConflictOption = false;

  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      if (/\bON\s+CONFLICT\b/i.test(node.text)) {
        hasOnConflictSql = true;
      }
    } else if (ts.isTemplateExpression(node)) {
      const staticText =
        node.head.text + node.templateSpans.map((s) => s.literal.text).join(" ");
      if (/\bON\s+CONFLICT\b/i.test(staticText)) {
        hasOnConflictSql = true;
      }
    } else if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isPropertyAccessExpression(expr) && expr.name.text === "upsert") {
        hasUpsertCall = true;
      }
    } else if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name)) {
      if (node.name.text === "onConflict" || node.name.text === "ignoreDuplicates") {
        hasOnConflictOption = true;
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(root);
  return hasOnConflictSql || (hasUpsertCall && hasOnConflictOption);
}

function containsDbWrite(root: ts.Node): boolean {
  let writes = false;
  const writeMethods = new Set(["query", "execute", "insert", "update", "upsert", "delete", "from"]);
  const visit = (node: ts.Node): void => {
    if (writes) {
      return;
    }
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isPropertyAccessExpression(expr) && writeMethods.has(expr.name.text)) {
        writes = true;
        return;
      }
      if (ts.isIdentifier(expr) && writeMethods.has(expr.text)) {
        writes = true;
        return;
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(root);
  return writes;
}

function isExported(node: ts.Node): boolean {
  const modifiers = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return Boolean(modifiers?.some((mod) => mod.kind === ts.SyntaxKind.ExportKeyword));
}

export function scanTypeScriptFile(relativeFile: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const seenKeys = new Set<string>();
  const lines = content.split(/\r?\n/);
  const scriptKind = relativeFile.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sourceFile = ts.createSourceFile(relativeFile, content, ts.ScriptTarget.Latest, true, scriptKind);

  const pushUnique = (finding: Finding): void => {
    const key = `${finding.ruleId}:${finding.file}:${finding.line}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      findings.push(finding);
    }
  };

  const isClientFile =
    /^\s*["']use client["']/.test(content) ||
    /(?:supabase[-_]?client|browser[-_]?client|components\/)/i.test(relativeFile);
  const isWebhookFile = /webhook/i.test(relativeFile);
  const isApiRouteFile =
    /(?:^|\/)api\/.+route\.tsx?$/i.test(relativeFile) ||
    /(?:^|\/)pages\/api\/.+\.tsx?$/i.test(relativeFile);
  const isHealthRoute = /(?:^|\/)api\/health(?:\/|$)/i.test(relativeFile);

  const interpolatedSqlVars = new Set<string>();

  const visit = (node: ts.Node): void => {
    // 1. Check NEXT_PUBLIC_* secret environment exposure in property access or element access
    if (ts.isPropertyAccessExpression(node)) {
      const propName = node.name.text;
      if (NEXT_PUBLIC_SECRET_ENV.test(propName)) {
        const loc = getLineCol(sourceFile, node.getStart(sourceFile));
        pushUnique({
          id: makeId("SECRET-001", relativeFile, loc.line, propName),
          ruleId: "SECRET-001",
          cwe: "CWE-798",
          severity: "CRITICAL",
          engine: "ts-ast",
          title: `Client-exposed secret environment variable (${propName})`,
          description:
            "Environment variables prefixed with NEXT_PUBLIC_ are inlined into browser JavaScript bundles and readable by any unauthenticated visitor.",
          file: relativeFile,
          line: loc.line,
          column: loc.column,
          codeSnippet: getSnippet(lines, loc.line),
          exploitProof: `Any visitor can inspect the Next.js client bundle and extract ${propName}, gaining privileged backend or RLS-bypassing access.`,
          remediationSummary:
            "Remove the NEXT_PUBLIC_ prefix, move privileged calls to a server-only module, and use NEXT_PUBLIC_SUPABASE_ANON_KEY with enforced PostgreSQL RLS in browser clients.",
          suppressionBlocked: false
        });
      }

      if (propName === "SUPABASE_SERVICE_ROLE_KEY" && isClientFile) {
        const loc = getLineCol(sourceFile, node.getStart(sourceFile));
        pushUnique({
          id: makeId("SECRET-001", relativeFile, loc.line, "client-service-role"),
          ruleId: "SECRET-001",
          cwe: "CWE-798",
          severity: "CRITICAL",
          engine: "ts-ast",
          title: "SUPABASE_SERVICE_ROLE_KEY referenced in client-side module",
          description:
            "The Supabase service_role key bypasses all PostgreSQL Row Level Security policies and must never be referenced in browser or shared client modules.",
          file: relativeFile,
          line: loc.line,
          column: loc.column,
          codeSnippet: getSnippet(lines, loc.line),
          exploitProof:
            "Exposing service_role in a client bundle allows any user to issue arbitrary PostgREST queries that bypass all tenant RLS policies.",
          remediationSummary:
            "Use NEXT_PUBLIC_SUPABASE_ANON_KEY in client modules and restrict service_role usage strictly to authenticated server-only administrative jobs.",
          suppressionBlocked: false
        });
      }
    }

    // 2. Check hardcoded secret literals
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      const text = node.text;
      for (const pattern of SECRET_LITERAL_PATTERNS) {
        if (pattern.regex.test(text)) {
          const loc = getLineCol(sourceFile, node.getStart(sourceFile));
          pushUnique({
            id: makeId("SECRET-001", relativeFile, loc.line, pattern.label),
            ruleId: "SECRET-001",
            cwe: "CWE-798",
            severity: "CRITICAL",
            engine: "ts-ast",
            title: `Hardcoded credential detected (${pattern.label})`,
            description:
              "A hardcoded credential or private token literal was detected in TypeScript source code.",
            file: relativeFile,
            line: loc.line,
            column: loc.column,
            codeSnippet: getSnippet(lines, loc.line),
            exploitProof:
              "Secrets committed to source control persist in Git history and build artifacts, enabling direct account or database compromise.",
            remediationSummary:
              "Rotate the leaked credential immediately and load it exclusively from a server-side secret manager or runtime environment variable.",
            suppressionBlocked: false
          });
          break;
        }
      }
    }

    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const varName = node.name.text;
      if (
        SENSITIVE_VAR_NAME.test(varName) &&
        (ts.isStringLiteral(node.initializer) || ts.isNoSubstitutionTemplateLiteral(node.initializer))
      ) {
        const value = node.initializer.text.trim();
        if (value.length >= 16 && !value.includes("REDACTED") && !value.startsWith("example")) {
          const loc = getLineCol(sourceFile, node.getStart(sourceFile));
          pushUnique({
            id: makeId("SECRET-001", relativeFile, loc.line, varName),
            ruleId: "SECRET-001",
            cwe: "CWE-798",
            severity: "CRITICAL",
            engine: "ts-ast",
            title: `Hardcoded secret assigned to ${varName}`,
            description: `Sensitive identifier "${varName}" is initialized with a hardcoded literal instead of a runtime environment variable.`,
            file: relativeFile,
            line: loc.line,
            column: loc.column,
            codeSnippet: getSnippet(lines, loc.line),
            exploitProof:
              "Static credentials checked into code can be extracted by anyone with repository or bundle read access.",
            remediationSummary: `Load ${varName} from process.env on the server and rotate the exposed secret.`,
            suppressionBlocked: false
          });
        }
      }

      // Track interpolated SQL template variables
      if (ts.isTemplateExpression(node.initializer)) {
        const rawText = node.initializer.getText(sourceFile);
        if (SQL_KEYWORDS.test(rawText)) {
          interpolatedSqlVars.add(varName);
          const loc = getLineCol(sourceFile, node.initializer.getStart(sourceFile));
          pushUnique({
            id: makeId("SQLI-001", relativeFile, loc.line, varName),
            ruleId: "SQLI-001",
            cwe: "CWE-89",
            severity: "CRITICAL",
            engine: "ts-ast",
            title: "Raw SQL template literal string interpolation",
            description:
              "SQL statement interpolates dynamic expressions directly into a template string rather than using parameterized placeholders ($1, $2).",
            file: relativeFile,
            line: loc.line,
            column: loc.column,
            codeSnippet: getSnippet(lines, loc.line),
            exploitProof:
              "Supplying a payload such as `' OR '1'='1` breaks out of the SQL literal and dumps cross-tenant records or executes arbitrary SQL.",
            remediationSummary:
              "Replace template interpolation with parameterized queries (e.g. pool.query('SELECT ... WHERE id = $1', [id])).",
            suppressionBlocked: false
          });
        }
      }
    }

    // 3. Direct SQL injection inside DB execution call expressions
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      const methodName = ts.isPropertyAccessExpression(expr)
        ? expr.name.text
        : ts.isIdentifier(expr)
          ? expr.text
          : "";

      if (DB_EXEC_METHODS.has(methodName) && node.arguments.length > 0) {
        const firstArg = node.arguments[0]!;
        const isInterpolatedTemplate =
          ts.isTemplateExpression(firstArg) && SQL_KEYWORDS.test(firstArg.getText(sourceFile));
        const isBinaryConcat =
          ts.isBinaryExpression(firstArg) &&
          firstArg.operatorToken.kind === ts.SyntaxKind.PlusToken &&
          SQL_KEYWORDS.test(firstArg.getText(sourceFile));
        const isTaintedVar = ts.isIdentifier(firstArg) && interpolatedSqlVars.has(firstArg.text);

        if (isInterpolatedTemplate || isBinaryConcat || isTaintedVar) {
          const loc = getLineCol(sourceFile, firstArg.getStart(sourceFile));
          pushUnique({
            id: makeId("SQLI-001", relativeFile, loc.line, methodName),
            ruleId: "SQLI-001",
            cwe: "CWE-89",
            severity: "CRITICAL",
            engine: "ts-ast",
            title: `Raw SQL injection in ${methodName}() call`,
            description: `Dynamic SQL string interpolation or concatenation is passed directly to ${methodName}().`,
            file: relativeFile,
            line: loc.line,
            column: loc.column,
            codeSnippet: getSnippet(lines, loc.line),
            exploitProof:
              "Attacker-controlled input reaches the PostgreSQL query parser unescaped, allowing full cross-tenant read/write SQL injection.",
            remediationSummary:
              "Pass a static SQL string with positional placeholders ($1, $2) and bind user values in the parameter array.",
            suppressionBlocked: false
          });
        }
      }
    }

    // 4. Inspect exported HTTP route handlers for Webhook verification/idempotency & Auth/RBAC guards
    const checkRouteHandler = (name: string, handlerNode: ts.Node): void => {
      if (!HTTP_ROUTE_METHODS.has(name)) {
        return;
      }
      const loc = getLineCol(sourceFile, handlerNode.getStart(sourceFile));

      if (isWebhookFile && (name === "POST" || name === "PUT")) {
        if (!containsIdentifierCall(handlerNode, WEBHOOK_VERIFY_IDENTIFIERS)) {
          pushUnique({
            id: makeId("WEBHOOK-001", relativeFile, loc.line, name),
            ruleId: "WEBHOOK-001",
            cwe: "CWE-345",
            severity: "CRITICAL",
            engine: "ts-ast",
            title: "Missing HMAC / Stripe signature verification in webhook handler",
            description:
              "Webhook endpoint parses and acts on incoming payloads without verifying the cryptographic webhook signature header.",
            file: relativeFile,
            line: loc.line,
            column: loc.column,
            codeSnippet: getSnippet(lines, loc.line),
            exploitProof:
              "An unauthenticated attacker can POST a forged `checkout.session.completed` or `invoice.paid` JSON payload to upgrade subscriptions for free.",
            remediationSummary:
              "Read the raw request body with request.text() and verify the `stripe-signature` header via stripe.webhooks.constructEvent() before processing.",
            suppressionBlocked: false
          });
        }

        if (containsDbWrite(handlerNode) && !containsIdempotencyPattern(handlerNode)) {
          pushUnique({
            id: makeId("WEBHOOK-002", relativeFile, loc.line, name),
            ruleId: "WEBHOOK-002",
            cwe: "CWE-345",
            severity: "HIGH",
            engine: "ts-ast",
            title: "Missing ON CONFLICT idempotency in webhook handler",
            description:
              "Webhook handler performs database mutations without recording processed event IDs with ON CONFLICT DO NOTHING deduplication.",
            file: relativeFile,
            line: loc.line,
            column: loc.column,
            codeSnippet: getSnippet(lines, loc.line),
            exploitProof:
              "Stripe retries or replayed webhook deliveries cause duplicate credit grants, double charges, or inconsistent billing states.",
            remediationSummary:
              "Insert event.id into a processed_webhook_events table using INSERT ... ON CONFLICT (event_id) DO NOTHING and exit early if zero rows are inserted.",
            suppressionBlocked: false
          });
        }
        return;
      }

      if (isApiRouteFile && !isWebhookFile && !isHealthRoute) {
        if (!containsIdentifierCall(handlerNode, AUTH_GUARD_IDENTIFIERS)) {
          pushUnique({
            id: makeId("AUTH-001", relativeFile, loc.line, name),
            ruleId: "AUTH-001",
            cwe: "CWE-306",
            severity: "HIGH",
            engine: "ts-ast",
            title: `Unauthenticated API route handler (${name})`,
            description: `Exported ${name} route handler does not invoke any authentication or RBAC authorization guard before accessing data.`,
            file: relativeFile,
            line: loc.line,
            column: loc.column,
            codeSnippet: getSnippet(lines, loc.line),
            exploitProof: `An anonymous caller can invoke ${name} on ${relativeFile} directly without a valid session or role check.`,
            remediationSummary:
              "Invoke an explicit server-side auth and RBAC guard (e.g. await requireAdmin(request)) at the top of the handler and return 401/403 on failure.",
            suppressionBlocked: false
          });
        }
      }
    };

    if (ts.isFunctionDeclaration(node) && isExported(node) && node.name) {
      checkRouteHandler(node.name.text, node);
    }

    if (ts.isVariableStatement(node) && isExported(node)) {
      for (const decl of node.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        ) {
          checkRouteHandler(decl.name.text, decl.initializer);
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return findings;
}
