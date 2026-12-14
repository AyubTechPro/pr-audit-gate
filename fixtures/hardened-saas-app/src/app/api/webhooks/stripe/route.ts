export interface QueryExecutor {
  query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[]; rowCount: number }>;
}

export interface StripeVerifier {
  webhooks: {
    constructEvent: (
      rawBody: string,
      signature: string,
      secret: string
    ) => { id: string; type: string; data: { object: { metadata: { workspaceId: string }; plan: string } } };
  };
}

export async function POST(
  request: Request,
  db: QueryExecutor,
  stripe: StripeVerifier
): Promise<Response> {
  const rawBody = await request.text();
  const signature = request.headers.get("stripe-signature");
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET ?? "";

  if (!signature || !webhookSecret) {
    return new Response("Missing webhook signature", { status: 400 });
  }

  const event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret);

  const dedup = await db.query(
    "INSERT INTO processed_webhook_events (event_id, event_type) VALUES ($1, $2) ON CONFLICT (event_id) DO NOTHING RETURNING event_id",
    [event.id, event.type]
  );

  if (dedup.rowCount === 0) {
    return Response.json({ received: true, duplicate: true });
  }

  if (event.type === "checkout.session.completed") {
    await db.query(
      "UPDATE workspaces SET plan_tier = $1 WHERE id = $2",
      [event.data.object.plan, event.data.object.metadata.workspaceId]
    );
  }

  return Response.json({ received: true });
}
