import { defineConfig } from "vitest/config";
import path from "node:path";

export default defineConfig({
  resolve: {
    alias: {
      "@pr-audit-gate/shared": path.resolve(__dirname, "packages/shared/src/index.ts"),
      "@pr-audit-gate/scanner-ts": path.resolve(__dirname, "packages/scanner-ts/src/index.ts"),
      "@pr-audit-gate/rls-verifier": path.resolve(__dirname, "packages/rls-verifier/src/index.ts"),
      "@pr-audit-gate/patch-engine": path.resolve(__dirname, "packages/patch-engine/src/index.ts"),
      "@pr-audit-gate/server": path.resolve(__dirname, "packages/server/src/index.ts")
    }
  },
  test: {
    environment: "node",
    include: ["tests/unit/**/*.test.ts"],
    testTimeout: 30000,
    hookTimeout: 30000
  }
});
