import { createApp, loadServerConfigFromEnv } from "./app.js";

async function main(): Promise<void> {
  const config = loadServerConfigFromEnv();
  const app = createApp(config);

  const port = Number.parseInt(process.env.PORT ?? "3200", 10);
  const host = process.env.HOST ?? "0.0.0.0";

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    process.stdout.write(`Received ${signal}. Closing PR Audit Gate server...\n`);
    try {
      await app.close();
      process.stdout.write("Server closed cleanly.\n");
      process.exit(0);
    } catch (err) {
      process.stderr.write(`Graceful shutdown error: ${String(err)}\n`);
      process.exit(1);
    }
  };

  process.on("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
  process.on("SIGINT", () => {
    void shutdown("SIGINT");
  });

  await app.listen({ port, host });
  process.stdout.write(
    `PR Audit Gate console & API listening on http://${host}:${port} (provider=${config.providerMode})\n`
  );
}

main().catch((err) => {
  process.stderr.write(`Fatal startup error: ${String(err)}\n`);
  process.exit(1);
});
