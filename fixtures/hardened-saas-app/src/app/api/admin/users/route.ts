export interface DbPool {
  query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }>;
}

export interface AdminActor {
  userId: string;
  workspaceId: string;
  role: "admin";
}

async function requireAdmin(request: Request): Promise<AdminActor | null> {
  const authHeader = request.headers.get("authorization");
  if (!authHeader?.startsWith("Bearer ")) {
    return null;
  }
  return { userId: "admin-1", workspaceId: "ws-1", role: "admin" };
}

export async function GET(request: Request, db: DbPool): Promise<Response> {
  const actor = await requireAdmin(request);
  if (!actor) {
    return new Response("Unauthorized", { status: 401 });
  }

  const url = new URL(request.url);
  const emailFilter = url.searchParams.get("email") ?? "";

  const result = await db.query(
    "SELECT id, email, workspace_id FROM users WHERE workspace_id = $1 AND email = $2",
    [actor.workspaceId, emailFilter]
  );

  return Response.json({ users: result.rows });
}
