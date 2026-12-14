import React, { useCallback, useEffect, useState } from "react";
import type { AuditReport, Finding, HealthResponse, TargetOption } from "./types";
import { KpiStrip } from "./components/KpiStrip";
import { RlsMatrix } from "./components/RlsMatrix";
import { FindingsLedger } from "./components/FindingsLedger";
import { FindingInspector } from "./components/FindingInspector";

const FALLBACK_TARGETS: TargetOption[] = [
  {
    id: "vulnerable-saas-app",
    label: "vulnerable-saas-app",
    description: "Intentionally vulnerable SaaS fixture with 8+ CWE defects."
  },
  {
    id: "hardened-saas-app",
    label: "hardened-saas-app",
    description: "Hardened SaaS baseline verifying 0 false positives."
  }
];

export const App: React.FC = () => {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [targets, setTargets] = useState<TargetOption[]>(FALLBACK_TARGETS);
  const [selectedTarget, setSelectedTarget] = useState<string>("vulnerable-saas-app");
  const [report, setReport] = useState<AuditReport | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const runAudit = useCallback(async (targetId: string): Promise<void> => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch("/api/audits/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: targetId })
      });
      if (!response.ok) {
        const body = (await response.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error ?? `Audit request failed with HTTP ${response.status}`);
      }
      const data = (await response.json()) as AuditReport;
      setReport(data);
      // Auto-select the #1 highest-severity finding immediately for split-pane inspection
      setSelectedFinding(data.findings[0] ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unexpected audit error");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const init = async (): Promise<void> => {
      try {
        const [healthRes, targetsRes] = await Promise.all([
          fetch("/api/health"),
          fetch("/api/targets")
        ]);
        if (active && healthRes.ok) {
          setHealth((await healthRes.json()) as HealthResponse);
        }
        if (active && targetsRes.ok) {
          const data = (await targetsRes.json()) as { targets?: TargetOption[] };
          if (data.targets && data.targets.length > 0) {
            setTargets(data.targets);
          }
        }
      } catch {
        // Keep fallback target list if initial metadata fetch fails
      }
      if (active) {
        await runAudit("vulnerable-saas-app");
      }
    };
    void init();
    return () => {
      active = false;
    };
  }, [runAudit]);

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A]">
      {/* Compact White Editorial Top Bar */}
      <header className="sticky top-0 z-10 border-b border-slate-200 bg-white">
        <div className="mx-auto flex h-14 max-w-[1380px] items-center justify-between gap-4 px-5">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-[#0F172A] font-mono text-xs font-bold tracking-tight text-white">
              PG
            </div>
            <div className="flex items-baseline gap-2.5">
              <h1 className="text-sm font-bold tracking-tight text-[#0F172A]">
                PR Audit Gate
              </h1>
              <span className="hidden text-slate-300 sm:inline">/</span>
              <span className="hidden text-xs font-medium text-slate-500 sm:inline">
                Deterministic AST &amp; Live PostgreSQL 16 RLS Security Workstation
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <div
              data-testid="pg-health-badge"
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] font-semibold ${
                health?.postgresConnected
                  ? "border-emerald-200 bg-[#ECFDF5] text-[#059669]"
                  : "border-slate-200 bg-slate-50 text-slate-600"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  health?.postgresConnected ? "bg-[#059669]" : "bg-amber-500"
                }`}
              />
              <span>PG 16</span>
            </div>

            <label htmlFor="target-selector" className="sr-only">
              Target Repository Fixture
            </label>
            <select
              id="target-selector"
              data-testid="target-selector"
              value={selectedTarget}
              onChange={(e) => setSelectedTarget(e.target.value)}
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs font-medium text-[#0F172A] focus:border-[#0F172A] focus:outline-none"
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.id}
                </option>
              ))}
            </select>

            <button
              type="button"
              disabled={loading}
              onClick={() => void runAudit(selectedTarget)}
              data-testid="run-audit-btn"
              className="rounded-md bg-[#0F172A] px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-slate-800 disabled:cursor-wait disabled:opacity-60"
            >
              {loading ? "Auditing..." : "Run Audit"}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto flex max-w-[1380px] flex-col gap-3.5 px-5 py-4">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-red-200 bg-[#FEF2F2] px-4 py-2.5 font-mono text-xs text-[#DC2626]"
          >
            {error}
          </div>
        )}

        <KpiStrip report={report} loading={loading} />

        {/* Split-Pane Workstation Layout (~58% Left / ~42% Right) */}
        <div className="grid grid-cols-12 items-start gap-4">
          <div className="col-span-7 flex min-w-0 flex-col gap-3.5">
            <RlsMatrix matrix={report?.rlsMatrix ?? null} />
            <FindingsLedger
              report={report}
              selectedFindingId={selectedFinding?.id ?? null}
              onSelectFinding={setSelectedFinding}
            />
          </div>

          <div className="col-span-5 min-w-0">
            <FindingInspector report={report} finding={selectedFinding} />
          </div>
        </div>
      </main>
    </div>
  );
};
