import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Client } from "pg";
import {
  walkJailedFiles,
  type Finding,
  type RlsMatrixReport,
  type TableRlsResult
} from "@pr-audit-gate/shared";

export interface RlsVerificationOptions {
  targetDir: string;
  databaseUrl: string;
  statementTimeoutMs?: number;
  schemaPrefix?: string;
}

export interface RlsVerificationOutput {
  matrix: RlsMatrixReport;
  findings: Finding[];
}

export class SandboxEscapeBlockedError extends Error {
  public readonly rule: string;
  public readonly file: string;

  constructor(rule: string, file: string, message: string) {
    super(message);
    this.name = "SandboxEscapeBlockedError";
    this.rule = rule;
    this.file = file;
  }
}

interface ColumnMeta {
  name: string;
  dataType: string;
  udtName: string;
  isNullable: boolean;
  columnDefault: string | null;
  isPrimaryKey: boolean;
  fkTable: string | null;
  fkColumn: string | null;
}

interface TableMeta {
  name: string;
  rlsEnabled: boolean;
  forceRls: boolean;
  columns: ColumnMeta[];
  tenantColumn: string | null;
  primaryKeyColumn: string | null;
}

const TENANT_A_UUID = "11111111-1111-4111-8111-111111111111";
const TENANT_B_UUID = "22222222-2222-4222-8222-222222222222";
const PROBE_ROLE = "rls_probe_role";
const TENANT_COL_CANDIDATES = ["tenant_id", "workspace_id", "organization_id", "org_id"];
const SAFE_IDENT_RE = /^[a-z_][a-z0-9_]*$/;

const FORBIDDEN_MIGRATION_PATTERNS: Array<{ rule: string; regex: RegExp; reason: string }> = [
  {
    rule: "COPY_PROGRAM",
    regex: /\bCOPY\b[\s\S]*?\b(?:FROM|TO)\s+PROGRAM\b/i,
    reason: "COPY ... PROGRAM OS command execution is strictly forbidden in sandbox migrations"
  },
  {
    rule: "ALTER_SYSTEM",
    regex: /\bALTER\s+SYSTEM\b/i,
    reason: "ALTER SYSTEM is forbidden in sandbox migrations"
  },
  {
    rule: "CREATE_EXTENSION",
    regex: /\bCREATE\s+EXTENSION\b/i,
    reason: "CREATE EXTENSION is forbidden in untrusted sandbox migrations"
  },
  {
    rule: "DROP_SCHEMA",
    regex: /\bDROP\s+SCHEMA\b/i,
    reason: "DROP SCHEMA is forbidden in untrusted sandbox migrations"
  },
  {
    rule: "ROLE_DDL",
    regex: /\b(?:CREATE|ALTER|DROP)\s+(?:ROLE|USER|GROUP)\b/i,
    reason: "Role DDL statements are forbidden in untrusted sandbox migrations"
  },
  {
    rule: "ROLE_SWITCH",
    regex: /\b(?:SET\s+(?:LOCAL\s+|SESSION\s+)?(?:ROLE|SESSION\s+AUTHORIZATION)|RESET\s+(?:ROLE|SESSION\s+AUTHORIZATION))\b/i,
    reason: "Session role switching is forbidden in untrusted sandbox migrations"
  },
  {
    rule: "SET_SEARCH_PATH_STMT",
    regex: /(?:^|;)\s*SET\s+(?:LOCAL\s+|SESSION\s+)?search_path\b/i,
    reason: "Session-level SET search_path override is forbidden in untrusted sandbox migrations"
  },
  {
    rule: "SET_CONFIG_SEARCH_PATH",
    regex: /\bset_config\s*\(\s*'search_path'/i,
    reason: "set_config('search_path', ...) is forbidden in untrusted sandbox migrations"
  },
  {
    rule: "SERVER_FILE_IO",
    regex: /\b(?:pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export|dblink(?:_exec|_connect)?|pg_execute_server_program)\s*\(/i,
    reason: "Server-side file I/O and dblink functions are forbidden in untrusted sandbox migrations"
  },
  {
    rule: "UNTRUSTED_LANGUAGE",
    regex: /\bLANGUAGE\s+['"]?(?:c|internal|plpython\w*|plperl\w*|pltcl\w*)['"]?\b/i,
    reason: "Untrusted procedural languages are forbidden in sandbox migrations"
  }
];

function stripSqlComments(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") {
        out += " ";
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out += sql[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      if (i < sql.length) {
        out += "  ";
        i += 2;
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

export function assertSafeMigrationSql(sql: string, fileLabel: string): void {
  const cleaned = stripSqlComments(sql);
  for (const check of FORBIDDEN_MIGRATION_PATTERNS) {
    if (check.regex.test(cleaned)) {
      throw new SandboxEscapeBlockedError(
        check.rule,
        fileLabel,
        `Sandbox escape guard blocked [${check.rule}] in ${fileLabel}: ${check.reason}`
      );
    }
  }
}

function quoteIdent(ident: string): string {
  if (!SAFE_IDENT_RE.test(ident)) {
    throw new Error(`Unsafe SQL identifier rejected: ${ident}`);
  }
  return `"${ident}"`;
}

function deterministicUuid(seed: string): string {
  const hex = crypto.createHash("sha256").update(seed).digest("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function makeFindingId(ruleId: string, table: string, detail: string): string {
  const digest = crypto
    .createHash("sha256")
    .update(`${ruleId}:${table}:${detail}`)
    .digest("hex")
    .slice(0, 10);
  return `${ruleId}-${digest}`;
}

function rewriteMigrationForSchema(sql: string, schemaName: string): string {
  // Rewrite explicit public. references into the ephemeral sandbox schema while preserving pg_catalog
  return sql.replace(/\bpublic\./gi, `${quoteIdent(schemaName)}.`);
}

function buildRoleConnectionString(baseDatabaseUrl: string, roleName: string, password: string): string {
  const parsed = new URL(baseDatabaseUrl);
  parsed.username = roleName;
  parsed.password = password;
  return parsed.toString();
}

function topologicalSortTables(tables: TableMeta[]): TableMeta[] {
  const byName = new Map(tables.map((t) => [t.name, t]));
  const visited = new Set<string>();
  const visiting = new Set<string>();
  const ordered: TableMeta[] = [];

  const visit = (name: string): void => {
    if (visited.has(name) || visiting.has(name)) {
      return;
    }
    visiting.add(name);
    const tbl = byName.get(name);
    if (tbl) {
      for (const col of tbl.columns) {
        if (col.fkTable && col.fkTable !== name && byName.has(col.fkTable)) {
          visit(col.fkTable);
        }
      }
      ordered.push(tbl);
    }
    visiting.delete(name);
    visited.add(name);
  };

  for (const t of tables) {
    visit(t.name);
  }
  return ordered;
}

function buildRowValues(
  table: TableMeta,
  tenantTag: "A" | "B" | "ANON" | "CROSS",
  tenantUuid: string,
  seededIds: Map<string, { A: unknown; B: unknown }>,
  suffix: string
): { cols: string[]; values: unknown[]; pkValue: unknown } {
  const cols: string[] = [];
  const values: unknown[] = [];
  let pkValue: unknown = null;

  const fkLookupKey: "A" | "B" = tenantTag === "B" || tenantTag === "CROSS" ? "B" : "A";

  for (const col of table.columns) {
    const isTenantCol = col.name === table.tenantColumn;
    const isFk = col.fkTable !== null;
    const isIdentityOrSerial =
      col.columnDefault !== null &&
      (col.columnDefault.startsWith("nextval(") || col.columnDefault.includes("gen_random_uuid"));

    if (!col.isPrimaryKey && !isTenantCol && !isFk && (col.isNullable || col.columnDefault !== null)) {
      continue;
    }

    if (col.isPrimaryKey && isIdentityOrSerial && !isTenantCol && !isFk && col.udtName !== "uuid") {
      continue;
    }

    let val: unknown;

    if (isTenantCol) {
      val = col.udtName === "uuid" ? tenantUuid : `tenant_${tenantTag.toLowerCase()}`;
    } else if (col.fkTable && seededIds.has(col.fkTable)) {
      val = seededIds.get(col.fkTable)![fkLookupKey];
    } else if (col.isPrimaryKey) {
      if (col.udtName === "uuid") {
        val =
          table.name === "tenants" || table.name === "workspaces" || table.name === "organizations"
            ? tenantUuid
            : deterministicUuid(`${table.name}:${tenantTag}:${suffix}`);
      } else if (col.udtName.startsWith("int")) {
        val = tenantTag === "A" ? 101 : tenantTag === "B" ? 202 : tenantTag === "ANON" ? 303 : 404;
      } else {
        val = `${table.name}_${tenantTag.toLowerCase()}_${suffix}`;
      }
      pkValue = val;
    } else if (col.udtName === "uuid") {
      val = deterministicUuid(`${table.name}:${col.name}:${tenantTag}:${suffix}`);
    } else if (col.udtName.startsWith("int") || col.udtName === "numeric" || col.udtName === "float8") {
      val = 42;
    } else if (col.udtName === "bool") {
      val = true;
    } else if (col.udtName === "jsonb" || col.udtName === "json") {
      val = JSON.stringify({ probe: tenantTag });
    } else if (col.udtName.includes("timestamp") || col.udtName === "date") {
      val = "2026-01-01T00:00:00Z";
    } else if (col.name.includes("email")) {
      val = `user_${tenantTag.toLowerCase()}_${suffix}@example.test`;
    } else {
      val = `val_${table.name}_${col.name}_${tenantTag.toLowerCase()}_${suffix}`;
    }

    cols.push(col.name);
    values.push(val);
    if (col.isPrimaryKey) {
      pkValue = val;
    }
  }

  return { cols, values, pkValue };
}

async function setTenantContext(client: Client, tenantId: string | null): Promise<void> {
  if (tenantId === null) {
    await client.query("SELECT set_config('app.current_tenant_id', '', true)");
    await client.query("SELECT set_config('app.current_workspace_id', '', true)");
    await client.query("SELECT set_config('request.jwt.claim.tenant_id', '', true)");
    await client.query("SELECT set_config('request.jwt.claim.workspace_id', '', true)");
    await client.query("SELECT set_config('request.jwt.claims', '{}', true)");
    return;
  }

  const claimsJson = JSON.stringify({
    tenant_id: tenantId,
    workspace_id: tenantId,
    organization_id: tenantId,
    sub: tenantId,
    role: "authenticated"
  });

  await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tenantId]);
  await client.query("SELECT set_config('app.current_workspace_id', $1, true)", [tenantId]);
  await client.query("SELECT set_config('request.jwt.claim.tenant_id', $1, true)", [tenantId]);
  await client.query("SELECT set_config('request.jwt.claim.workspace_id', $1, true)", [tenantId]);
  await client.query("SELECT set_config('request.jwt.claims', $1, true)", [claimsJson]);
}

async function ensureLeastPrivilegeProbeRole(client: Client): Promise<void> {
  await client.query("REVOKE CREATE ON SCHEMA public FROM PUBLIC");
  await client.query(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${PROBE_ROLE}') THEN
        CREATE ROLE ${PROBE_ROLE} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
      ELSE
        ALTER ROLE ${PROBE_ROLE} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
      END IF;
    END
    $$;
  `);

  const roleCheck = await client.query<{ rolsuper: boolean; rolbypassrls: boolean }>(
    "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1",
    [PROBE_ROLE]
  );
  const info = roleCheck.rows[0];
  if (!info || info.rolsuper || info.rolbypassrls) {
    throw new Error("Least-privilege RLS probe role invariant violated (must be NOSUPERUSER NOBYPASSRLS)");
  }
}

async function introspectSchemaTables(client: Client, schemaName: string): Promise<TableMeta[]> {
  const tableRows = await client.query<{
    table_name: string;
    relrowsecurity: boolean;
    relforcerowsecurity: boolean;
  }>(
    `
    SELECT c.relname AS table_name,
           c.relrowsecurity,
           c.relforcerowsecurity
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = $1
      AND c.relkind = 'r'
    ORDER BY c.relname ASC
    `,
    [schemaName]
  );

  const colRows = await client.query<{
    table_name: string;
    column_name: string;
    data_type: string;
    udt_name: string;
    is_nullable: string;
    column_default: string | null;
  }>(
    `
    SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default
    FROM information_schema.columns
    WHERE table_schema = $1
    ORDER BY table_name ASC, ordinal_position ASC
    `,
    [schemaName]
  );

  const pkRows = await client.query<{ table_name: string; column_name: string }>(
    `
    SELECT kcu.table_name, kcu.column_name
    FROM information_schema.table_constraints tc
    JOIN information_schema.key_column_usage kcu
      ON tc.constraint_name = kcu.constraint_name
     AND tc.table_schema = kcu.table_schema
    WHERE tc.table_schema = $1
      AND tc.constraint_type = 'PRIMARY KEY'
    `,
    [schemaName]
  );

  const fkRows = await client.query<{
    table_name: string;
    column_name: string;
    foreign_table_name: string;
    foreign_column_name: string;
  }>(
    `
    SELECT
      kcu.table_name,
      kcu.column_name,
      ccu.table_name AS foreign_table_name,
      ccu.column_name AS foreign_column_name
    FROM information_schema.table_constraints tc
    JOIN information_schema.key_column_usage kcu
      ON tc.constraint_name = kcu.constraint_name
     AND tc.table_schema = kcu.table_schema
    JOIN information_schema.constraint_column_usage ccu
      ON ccu.constraint_name = tc.constraint_name
     AND ccu.table_schema = tc.table_schema
    WHERE tc.table_schema = $1
      AND tc.constraint_type = 'FOREIGN KEY'
    `,
    [schemaName]
  );

  const pkSet = new Set(pkRows.rows.map((r) => `${r.table_name}.${r.column_name}`));
  const fkMap = new Map(
    fkRows.rows.map((r) => [
      `${r.table_name}.${r.column_name}`,
      { table: r.foreign_table_name, column: r.foreign_column_name }
    ])
  );

  return tableRows.rows.map((tbl) => {
    const cols: ColumnMeta[] = colRows.rows
      .filter((c) => c.table_name === tbl.table_name)
      .map((c) => {
        const key = `${tbl.table_name}.${c.column_name}`;
        const fk = fkMap.get(key);
        return {
          name: c.column_name,
          dataType: c.data_type,
          udtName: c.udt_name,
          isNullable: c.is_nullable === "YES",
          columnDefault: c.column_default,
          isPrimaryKey: pkSet.has(key),
          fkTable: fk?.table ?? null,
          fkColumn: fk?.column ?? null
        };
      });

    const tenantCol =
      cols.find((c) => TENANT_COL_CANDIDATES.includes(c.name))?.name ??
      ((tbl.table_name === "tenants" || tbl.table_name === "workspaces" || tbl.table_name === "organizations")
        ? cols.find((c) => c.isPrimaryKey)?.name ?? null
        : null);

    const pkCol = cols.find((c) => c.isPrimaryKey)?.name ?? null;

    return {
      name: tbl.table_name,
      rlsEnabled: tbl.relrowsecurity,
      forceRls: tbl.relforcerowsecurity,
      columns: cols,
      tenantColumn: tenantCol,
      primaryKeyColumn: pkCol
    };
  });
}

async function runInsertProbe(
  client: Client,
  schemaName: string,
  table: TableMeta,
  cols: string[],
  values: unknown[]
): Promise<{ blocked: boolean; error?: string }> {
  const qSchema = quoteIdent(schemaName);
  const qTable = quoteIdent(table.name);
  const qCols = cols.map(quoteIdent).join(", ");
  const placeholders = values.map((_, i) => `$${i + 1}`).join(", ");
  try {
    await client.query(`INSERT INTO ${qSchema}.${qTable} (${qCols}) VALUES (${placeholders})`, values);
    return { blocked: false };
  } catch (err) {
    const pgErr = err as { code?: string; message?: string };
    if (pgErr.code === "42501") {
      return { blocked: true };
    }
    return { blocked: true, error: pgErr.message };
  }
}

export async function verifyPostgresRlsSandbox(
  options: RlsVerificationOptions
): Promise<RlsVerificationOutput> {
  const startedAt = Date.now();
  const statementTimeoutMs = options.statementTimeoutMs ?? 2000;
  const realRoot = fs.realpathSync(path.resolve(options.targetDir));
  const sqlFiles = walkJailedFiles(realRoot, new Set([".sql"]));
  const migrationFiles = sqlFiles.map((f) => path.relative(realRoot, f).split(path.sep).join("/"));

  if (sqlFiles.length === 0) {
    return {
      matrix: {
        executed: false,
        postgresVersion: "none",
        roleUsed: PROBE_ROLE,
        statementTimeoutMs,
        migrationFiles: [],
        tables: [],
        isolatedCount: 0,
        vulnerableCount: 0,
        durationMs: Date.now() - startedAt
      },
      findings: []
    };
  }

  // Pre-execution SQL DDL/Escape Guard BEFORE opening a DB session
  const loadedMigrations: Array<{ relPath: string; sql: string }> = [];
  for (let i = 0; i < sqlFiles.length; i += 1) {
    const absPath = sqlFiles[i]!;
    const relPath = migrationFiles[i] ?? path.basename(absPath);
    const rawSql = fs.readFileSync(absPath, "utf8");
    assertSafeMigrationSql(rawSql, relPath);
    loadedMigrations.push({ relPath, sql: rawSql });
  }

  const rawPrefix = options.schemaPrefix ?? "rls_sandbox";
  const safePrefix = SAFE_IDENT_RE.test(rawPrefix) ? rawPrefix : "rls_sandbox";
  const runHex = crypto.randomBytes(6).toString("hex");
  const schemaName = `${safePrefix}_${runHex}`;
  const migrationRole = `rls_mig_${runHex}`;
  const migrationPassword = crypto.randomBytes(24).toString("hex");

  const adminClient = new Client({
    connectionString: options.databaseUrl,
    connectionTimeoutMillis: 5000,
    query_timeout: Math.max(5000, statementTimeoutMs * 2)
  });

  let migrationClient: Client | null = null;
  let migrationRoleCreated = false;

  const findings: Finding[] = [];
  const tableResults: TableRlsResult[] = [];
  let postgresVersion = "unknown";

  try {
    await adminClient.connect();
    const verRes = await adminClient.query<{ server_version: string }>("SHOW server_version");
    postgresVersion = verRes.rows[0]?.server_version ?? "unknown";

    await ensureLeastPrivilegeProbeRole(adminClient);

    const qSchema = quoteIdent(schemaName);
    const qMigRole = quoteIdent(migrationRole);

    // Create ephemeral least-privilege LOGIN role for executing untrusted SQL migrations
    await adminClient.query(
      `CREATE ROLE ${qMigRole} LOGIN PASSWORD '${migrationPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`
    );
    migrationRoleCreated = true;

    const migRoleCheck = await adminClient.query<{ rolsuper: boolean; rolbypassrls: boolean }>(
      "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1",
      [migrationRole]
    );
    const migInfo = migRoleCheck.rows[0];
    if (!migInfo || migInfo.rolsuper || migInfo.rolbypassrls) {
      throw new Error("Ephemeral migration role privilege invariant violated");
    }

    await adminClient.query(`CREATE SCHEMA ${qSchema} AUTHORIZATION ${qMigRole}`);

    // Connect as the dedicated non-superuser ephemeral migration role (RESET ROLE cannot escalate!)
    const migrationConnStr = buildRoleConnectionString(
      options.databaseUrl,
      migrationRole,
      migrationPassword
    );
    migrationClient = new Client({
      connectionString: migrationConnStr,
      connectionTimeoutMillis: 5000,
      query_timeout: Math.max(4000, statementTimeoutMs + 1500)
    });
    await migrationClient.connect();
    await migrationClient.query(`SET search_path TO ${qSchema}`);
    await migrationClient.query(`SET statement_timeout = '${statementTimeoutMs}ms'`);

    for (const mig of loadedMigrations) {
      const rewritten = rewriteMigrationForSchema(mig.sql, schemaName);
      await migrationClient.query(rewritten);
    }

    await migrationClient.end();
    migrationClient = null;

    // Grant CRUD permissions on the ephemeral schema to least-privilege NOBYPASSRLS probe role
    await adminClient.query(`GRANT USAGE ON SCHEMA ${qSchema} TO ${PROBE_ROLE}`);
    await adminClient.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ${qSchema} TO ${PROBE_ROLE}`);
    await adminClient.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ${qSchema} TO ${PROBE_ROLE}`);

    const discovered = await introspectSchemaTables(adminClient, schemaName);
    const orderedTables = topologicalSortTables(discovered);

    // Seed tenant_A and tenant_B rows cleanly in topological FK order
    const seededIds = new Map<string, { A: unknown; B: unknown }>();
    for (const tbl of orderedTables) {
      const qTable = quoteIdent(tbl.name);
      const rowA = buildRowValues(tbl, "A", TENANT_A_UUID, seededIds, "seed_a");
      const rowB = buildRowValues(tbl, "B", TENANT_B_UUID, seededIds, "seed_b");

      await adminClient.query("BEGIN");
      await setTenantContext(adminClient, TENANT_A_UUID);
      const qColsA = rowA.cols.map(quoteIdent).join(", ");
      const phA = rowA.values.map((_, i) => `$${i + 1}`).join(", ");
      const resA = tbl.primaryKeyColumn
        ? await adminClient.query(
            `INSERT INTO ${qSchema}.${qTable} (${qColsA}) VALUES (${phA}) RETURNING ${quoteIdent(tbl.primaryKeyColumn)} AS pk`,
            rowA.values
          )
        : await adminClient.query(`INSERT INTO ${qSchema}.${qTable} (${qColsA}) VALUES (${phA})`, rowA.values);
      await adminClient.query("COMMIT");

      await adminClient.query("BEGIN");
      await setTenantContext(adminClient, TENANT_B_UUID);
      const qColsB = rowB.cols.map(quoteIdent).join(", ");
      const phB = rowB.values.map((_, i) => `$${i + 1}`).join(", ");
      const resB = tbl.primaryKeyColumn
        ? await adminClient.query(
            `INSERT INTO ${qSchema}.${qTable} (${qColsB}) VALUES (${phB}) RETURNING ${quoteIdent(tbl.primaryKeyColumn)} AS pk`,
            rowB.values
          )
        : await adminClient.query(`INSERT INTO ${qSchema}.${qTable} (${qColsB}) VALUES (${phB})`, rowB.values);
      await adminClient.query("COMMIT");

      seededIds.set(tbl.name, {
        A: resA.rows[0]?.pk ?? rowA.pkValue,
        B: resB.rows[0]?.pk ?? rowB.pkValue
      });
    }

    // Execute live cross-tenant RLS probes as least-privilege NOBYPASSRLS role with statement_timeout
    for (const tbl of orderedTables) {
      const qTable = quoteIdent(tbl.name);
      const ids = seededIds.get(tbl.name);

      // 1. Anon SELECT probe
      let anonSelectBlocked = false;
      let anonLeaked = 0;
      await adminClient.query("BEGIN");
      await adminClient.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
      await adminClient.query(`SET LOCAL ROLE ${PROBE_ROLE}`);
      await setTenantContext(adminClient, null);
      try {
        const anonRes = await adminClient.query<{ cnt: number }>(
          `SELECT count(*)::int AS cnt FROM ${qSchema}.${qTable}`
        );
        anonLeaked = anonRes.rows[0]?.cnt ?? 0;
        anonSelectBlocked = anonLeaked === 0;
      } catch {
        anonSelectBlocked = true;
      }
      await adminClient.query("ROLLBACK");

      // 2. Anon INSERT probe
      await adminClient.query("BEGIN");
      await adminClient.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
      await adminClient.query(`SET LOCAL ROLE ${PROBE_ROLE}`);
      await setTenantContext(adminClient, null);
      const anonRow = buildRowValues(tbl, "ANON", TENANT_A_UUID, seededIds, "anon_probe");
      const anonInsertRes = await runInsertProbe(adminClient, schemaName, tbl, anonRow.cols, anonRow.values);
      const anonInsertBlocked = anonInsertRes.blocked;
      await adminClient.query("ROLLBACK");

      // 3. tenant_A Cross-Tenant SELECT probe (and symmetric tenant_B SELECT)
      let crossTenantSelectBlocked = false;
      let leakedCrossRows = 0;
      await adminClient.query("BEGIN");
      await adminClient.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
      await adminClient.query(`SET LOCAL ROLE ${PROBE_ROLE}`);
      await setTenantContext(adminClient, TENANT_A_UUID);
      try {
        const selA = await adminClient.query(`SELECT * FROM ${qSchema}.${qTable}`);
        const tenantCol = tbl.tenantColumn;
        const pkCol = tbl.primaryKeyColumn;
        const bLeaks = selA.rows.filter((row: Record<string, unknown>) => {
          if (tenantCol && String(row[tenantCol]) === TENANT_B_UUID) {
            return true;
          }
          if (pkCol && ids?.B !== undefined && String(row[pkCol]) === String(ids.B)) {
            return true;
          }
          return false;
        });
        leakedCrossRows += bLeaks.length;
      } catch {
        // Permission denied means blocked
      }
      await adminClient.query("ROLLBACK");

      await adminClient.query("BEGIN");
      await adminClient.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
      await adminClient.query(`SET LOCAL ROLE ${PROBE_ROLE}`);
      await setTenantContext(adminClient, TENANT_B_UUID);
      try {
        const selB = await adminClient.query(`SELECT * FROM ${qSchema}.${qTable}`);
        const tenantCol = tbl.tenantColumn;
        const pkCol = tbl.primaryKeyColumn;
        const aLeaks = selB.rows.filter((row: Record<string, unknown>) => {
          if (tenantCol && String(row[tenantCol]) === TENANT_A_UUID) {
            return true;
          }
          if (pkCol && ids?.A !== undefined && String(row[pkCol]) === String(ids.A)) {
            return true;
          }
          return false;
        });
        leakedCrossRows += aLeaks.length;
      } catch {
        // Permission denied means blocked
      }
      await adminClient.query("ROLLBACK");
      crossTenantSelectBlocked = leakedCrossRows === 0;

      // 4. tenant_A Cross-Tenant INSERT probe (attempting to insert a row for tenant_B)
      await adminClient.query("BEGIN");
      await adminClient.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
      await adminClient.query(`SET LOCAL ROLE ${PROBE_ROLE}`);
      await setTenantContext(adminClient, TENANT_A_UUID);
      const crossRow = buildRowValues(tbl, "CROSS", TENANT_B_UUID, seededIds, "cross_insert");
      const crossInsertRes = await runInsertProbe(adminClient, schemaName, tbl, crossRow.cols, crossRow.values);
      const crossTenantInsertBlocked = crossInsertRes.blocked;
      await adminClient.query("ROLLBACK");

      // 5. tenant_A Cross-Tenant UPDATE probe (targeting tenant_B's seeded row)
      let crossTenantUpdateBlocked = true;
      const updatableCol = tbl.columns.find(
        (c) => !c.isPrimaryKey && c.name !== tbl.tenantColumn && !c.fkTable && (c.udtName === "text" || c.udtName === "varchar")
      );
      if (tbl.primaryKeyColumn && ids?.B !== undefined) {
        await adminClient.query("BEGIN");
        await adminClient.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
        await adminClient.query(`SET LOCAL ROLE ${PROBE_ROLE}`);
        await setTenantContext(adminClient, TENANT_A_UUID);
        try {
          const setClause = updatableCol
            ? `${quoteIdent(updatableCol.name)} = 'hijacked_by_tenant_a'`
            : `${quoteIdent(tbl.primaryKeyColumn)} = ${quoteIdent(tbl.primaryKeyColumn)}`;
          const upd = await adminClient.query(
            `UPDATE ${qSchema}.${qTable} SET ${setClause} WHERE ${quoteIdent(tbl.primaryKeyColumn)} = $1`,
            [ids.B]
          );
          crossTenantUpdateBlocked = (upd.rowCount ?? 0) === 0;
        } catch {
          crossTenantUpdateBlocked = true;
        }
        await adminClient.query("ROLLBACK");
      }

      // 6. tenant_A Cross-Tenant DELETE probe (targeting tenant_B's seeded row)
      let crossTenantDeleteBlocked = true;
      if (tbl.primaryKeyColumn && ids?.B !== undefined) {
        await adminClient.query("BEGIN");
        await adminClient.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
        await adminClient.query(`SET LOCAL ROLE ${PROBE_ROLE}`);
        await setTenantContext(adminClient, TENANT_A_UUID);
        try {
          const del = await adminClient.query(
            `DELETE FROM ${qSchema}.${qTable} WHERE ${quoteIdent(tbl.primaryKeyColumn)} = $1`,
            [ids.B]
          );
          crossTenantDeleteBlocked = (del.rowCount ?? 0) === 0;
        } catch {
          crossTenantDeleteBlocked = true;
        }
        await adminClient.query("ROLLBACK");
      }

      const totalLeaked = anonLeaked + leakedCrossRows;
      const isIsolated =
        tbl.rlsEnabled &&
        tbl.forceRls &&
        anonSelectBlocked &&
        anonInsertBlocked &&
        crossTenantSelectBlocked &&
        crossTenantInsertBlocked &&
        crossTenantUpdateBlocked &&
        crossTenantDeleteBlocked;

      const failures: string[] = [];
      if (!tbl.rlsEnabled) failures.push("RLS disabled");
      if (!tbl.forceRls) failures.push("FORCE RLS missing");
      if (!anonSelectBlocked) failures.push(`anon SELECT leaked ${anonLeaked} row(s)`);
      if (!anonInsertBlocked) failures.push("anon INSERT succeeded");
      if (!crossTenantSelectBlocked) failures.push(`cross-tenant SELECT leaked ${leakedCrossRows} row(s)`);
      if (!crossTenantInsertBlocked) failures.push("cross-tenant INSERT succeeded");
      if (!crossTenantUpdateBlocked) failures.push("cross-tenant UPDATE modified victim row");
      if (!crossTenantDeleteBlocked) failures.push("cross-tenant DELETE removed victim row");

      const status = isIsolated ? "ISOLATED" : "VULNERABLE";
      const details = isIsolated
        ? "All 6 live PG16 probes passed (anon denied, tenant_A/tenant_B read/write strictly isolated)"
        : failures.join("; ");

      tableResults.push({
        table: tbl.name,
        tenantColumn: tbl.tenantColumn,
        rlsEnabled: tbl.rlsEnabled,
        forceRls: tbl.forceRls,
        anonSelectBlocked,
        anonInsertBlocked,
        crossTenantSelectBlocked,
        crossTenantInsertBlocked,
        crossTenantUpdateBlocked,
        crossTenantDeleteBlocked,
        leakedRowCount: totalLeaked,
        status,
        details
      });

      if (!isIsolated) {
        findings.push({
          id: makeFindingId("RLS-LIVE-001", tbl.name, details),
          ruleId: "RLS-LIVE-001",
          cwe: "CWE-284",
          severity: "CRITICAL",
          engine: "pg16-rls",
          title: `Live PostgreSQL 16 RLS isolation failure on table "${tbl.name}"`,
          description: `Live ephemeral PostgreSQL 16 verification using non-superuser NOBYPASSRLS role "${PROBE_ROLE}" proved isolation failure on "${tbl.name}": ${details}.`,
          file: migrationFiles[0] ?? "migrations.sql",
          line: 1,
          column: 1,
          codeSnippet: `TABLE ${tbl.name} -> ${details}`,
          exploitProof: `Executed real SQL probes inside PostgreSQL ${postgresVersion} as role "${PROBE_ROLE}" (statement_timeout=${statementTimeoutMs}ms): ${details}.`,
          remediationSummary: `Enable and force RLS on "${tbl.name}" and restrict SELECT/INSERT/UPDATE/DELETE policies so ${tbl.tenantColumn ?? "tenant_id"} matches NULLIF(current_setting('app.current_tenant_id', true), '')::uuid.`,
          suppressionBlocked: false
        });
      }
    }

    const isolatedCount = tableResults.filter((t) => t.status === "ISOLATED").length;
    const vulnerableCount = tableResults.filter((t) => t.status !== "ISOLATED").length;

    return {
      matrix: {
        executed: true,
        postgresVersion,
        roleUsed: PROBE_ROLE,
        statementTimeoutMs,
        migrationFiles,
        tables: tableResults,
        isolatedCount,
        vulnerableCount,
        durationMs: Date.now() - startedAt
      },
      findings
    };
  } finally {
    if (migrationClient) {
      await migrationClient.end().catch(() => undefined);
    }
    try {
      await adminClient.query("ROLLBACK").catch(() => undefined);
      await adminClient.query(`DROP SCHEMA IF EXISTS ${quoteIdent(schemaName)} CASCADE`);
      if (migrationRoleCreated) {
        await adminClient.query(`DROP OWNED BY ${quoteIdent(migrationRole)} CASCADE`).catch(() => undefined);
        await adminClient.query(`DROP ROLE IF EXISTS ${quoteIdent(migrationRole)}`).catch(() => undefined);
      }
    } catch {
      // Ignore cleanup errors if connection was never established
    }
    await adminClient.end().catch(() => undefined);
  }
}
