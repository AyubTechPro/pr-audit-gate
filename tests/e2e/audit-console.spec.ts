import { expect, test } from "@playwright/test";

test.describe("PR Audit Gate Light-Mode Split Workstation (1440x900)", () => {
  test("verifies Light-Mode UI, auto-selected diff inspector, vulnerable -> BLOCKED, hardened -> PASSED, headers & zero clipping", async ({
    page
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 });

    const response = await page.goto("/", { waitUntil: "networkidle" });
    expect(response).not.toBeNull();
    expect(response!.status()).toBe(200);

    // Verify strict HTTP security headers on page response
    const headers = response!.headers();
    expect(headers["x-frame-options"]).toBe("DENY");
    expect(headers["x-content-type-options"]).toBe("nosniff");
    expect(headers["content-security-policy"]).toContain("default-src 'self'");
    expect(headers["referrer-policy"]).toBe("no-referrer");

    // Verify Light-Mode page canvas (#F8FAFC -> rgb(248, 250, 252))
    const bgColor = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(bgColor).toBe("rgb(248, 250, 252)");

    // Wait for initial vulnerable-saas-app audit to settle as BLOCKED
    await expect(page.getByTestId("gate-verdict")).toHaveText("BLOCKED", { timeout: 20000 });
    await expect(page.getByTestId("kpi-rls-isolated")).toHaveText("1/3");
    await expect(page.getByTestId("rls-row-workspaces")).toContainText("ISOLATED");
    await expect(page.getByTestId("rls-row-billing_invoices")).toContainText("VULNERABLE");
    await expect(page.getByTestId("rls-row-workspace_documents")).toContainText("VULNERABLE");

    // Split-pane Finding Inspector auto-selects #1 CRITICAL finding immediately without clicks
    await expect(page.getByTestId("finding-inspector")).toContainText("Exploit Proof");
    await expect(page.getByTestId("remediation-diff-viewer")).toBeVisible();

    // Clicking another finding in the left pane updates the right inspector
    await page.getByTestId("finding-row-PROMPT-001").first().click();
    await expect(page.getByTestId("finding-inspector")).toContainText("PROMPT-001");

    // Verify SARIF and JSON download buttons are enabled
    await expect(page.getByTestId("download-sarif-btn")).toBeEnabled();
    await expect(page.getByTestId("download-json-btn")).toBeEnabled();

    // Verify zero horizontal clipping at 1440x900
    const overflowVuln = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth
    }));
    expect(overflowVuln.scrollWidth).toBeLessThanOrEqual(overflowVuln.clientWidth);

    // Switch to hardened-saas-app and re-run audit
    await page.getByTestId("target-selector").selectOption("hardened-saas-app");
    await page.getByTestId("run-audit-btn").click();

    await expect(page.getByTestId("gate-verdict")).toHaveText("PASSED", { timeout: 20000 });
    await expect(page.getByTestId("kpi-critical")).toHaveText("0");
    await expect(page.getByTestId("kpi-high")).toHaveText("0");
    await expect(page.getByTestId("kpi-total")).toContainText("0");
    await expect(page.getByTestId("kpi-rls-isolated")).toHaveText("3/3");
    await expect(page.getByTestId("findings-empty-state")).toBeVisible();
    await expect(page.getByTestId("finding-inspector")).toContainText(
      "All Security & PG16 RLS Gates Passed"
    );

    // Verify zero horizontal clipping on PASSED view
    const overflowHardened = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth
    }));
    expect(overflowHardened.scrollWidth).toBeLessThanOrEqual(overflowHardened.clientWidth);
  });
});
