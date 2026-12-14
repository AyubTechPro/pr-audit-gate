export interface QueryExecutor {
  query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[]; rowCount: number }>;
}

export async function POST(request: Request, db: QueryExecutor): Promise<Response> {
  // Missing stripe.webhooks.constructEvent() HMAC signature verification
  const payload = (await request.json()) as {
    id: string;
    type: string;
    data: { object: { metadata: { workspaceId: string }; plan: string } };
  };

  if (payload.type === "checkout.session.completed") {
    // Missing ON CONFLICT idempotency guard
    await db.query(
      "UPDATE workspaces SET plan_tier = $1 WHERE id = $2",
      [payload.data.object.plan, payload.data.object.metadata.workspaceId]
    );
  }

  return Response.json({ received: true });
}
