export interface DbPool {
  query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }>;
}

export async function GET(request: Request, db: DbPool): Promise<Response> {
  // Missing authentication / RBAC guard
  const url = new URL(request.url);
  const emailFilter = url.searchParams.get("email") ?? "";

  // Raw SQL template interpolation vulnerability
  const queryText = `SELECT id, email, workspace_id FROM users WHERE email = '${emailFilter}'`;
  const result = await db.query(queryText);

  return Response.json({ users: result.rows });
}
