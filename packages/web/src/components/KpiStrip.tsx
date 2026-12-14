import React from "react";
import type { AuditReport } from "../types";

interface KpiStripProps {
  report: AuditReport | null;
  loading: boolean;
}

export const KpiStrip: React.FC<KpiStripProps> = ({ report, loading }) => {
  const s = report?.summary;
  const isBlocked = s?.verdict === "BLOCKED";
  const isPassed = s?.verdict === "PASSED";
  const allRlsIsolated = Boolean(s && s.rlsTablesTotal > 0 && s.rlsTablesIsolated === s.rlsTablesTotal);

  return (
    <section
      aria-label="Audit Summary Metrics"
      className="grid grid-cols-4 gap-3"
      data-testid="kpi-strip"
    >
      {/* 1. Gate Verdict */}
      <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Gate Verdict
          </span>
          {s && !loading && (
            <span className="font-mono text-[11px] font-medium text-slate-500">
              exit {s.exitCode}
            </span>
          )}
        </div>
        <div className="mt-2 flex items-center gap-2.5">
          <span
            data-testid="gate-verdict"
            className={`inline-flex items-center rounded-md border px-2.5 py-0.5 font-mono text-sm font-bold tracking-wide ${
              loading
                ? "border-slate-200 bg-slate-100 text-slate-600"
                : isBlocked
                  ? "border-red-200 bg-[#FEF2F2] text-[#DC2626]"
                  : isPassed
                    ? "border-emerald-200 bg-[#ECFDF5] text-[#059669]"
                    : "border-slate-200 bg-slate-100 text-slate-600"
            }`}
          >
            {loading ? "RUNNING" : s ? s.verdict : "IDLE"}
          </span>
          <span className="truncate text-xs text-slate-500">
            {s ? `${s.scanDurationMs}ms · ${s.filesScanned} files` : "Ready"}
          </span>
        </div>
      </div>

      {/* 2. Findings Breakdown */}
      <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Findings
          </span>
          <span data-testid="kpi-total" className="font-mono text-[11px] font-semibold text-slate-600">
            {s ? s.totalFindings : 0} total
          </span>
        </div>
        <div className="mt-2 flex items-baseline gap-2 font-mono text-sm">
          <span className="inline-flex items-baseline gap-1">
            <span
              data-testid="kpi-critical"
              className={`text-lg font-bold ${
                (s?.criticalCount ?? 0) > 0 ? "text-[#DC2626]" : "text-[#059669]"
              }`}
            >
              {s ? s.criticalCount : 0}
            </span>
            <span className="text-xs font-medium text-slate-500">Crit</span>
          </span>
          <span className="text-slate-300">·</span>
          <span className="inline-flex items-baseline gap-1">
            <span
              data-testid="kpi-high"
              className={`text-lg font-bold ${
                (s?.highCount ?? 0) > 0 ? "text-amber-600" : "text-[#059669]"
              }`}
            >
              {s ? s.highCount : 0}
            </span>
            <span className="text-xs font-medium text-slate-500">High</span>
          </span>
          <span className="text-slate-300">·</span>
          <span className="inline-flex items-baseline gap-1">
            <span data-testid="kpi-medium" className="text-lg font-bold text-slate-700">
              {s ? s.mediumCount : 0}
            </span>
            <span className="text-xs font-medium text-slate-500">Med</span>
          </span>
        </div>
      </div>

      {/* 3. Live PG16 RLS Isolation */}
      <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            PG16 Live RLS
          </span>
          <span className="font-mono text-[11px] text-slate-500">NOBYPASSRLS</span>
        </div>
        <div className="mt-2 flex items-baseline gap-2 font-mono">
          <span
            data-testid="kpi-rls-isolated"
            className={`text-lg font-bold ${
              allRlsIsolated
                ? "text-[#059669]"
                : s && s.rlsTablesTotal > 0
                  ? "text-[#DC2626]"
                  : "text-slate-700"
            }`}
          >
            {s ? `${s.rlsTablesIsolated}/${s.rlsTablesTotal}` : "0/0"}
          </span>
          <span className="text-xs font-medium text-slate-500">Isolated</span>
        </div>
      </div>

      {/* 4. Secrets Scrubbed */}
      <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Secrets Scrubbed
          </span>
          <span className="font-mono text-[11px] text-slate-500">Pre-Egress</span>
        </div>
        <div className="mt-2 flex items-baseline gap-2 font-mono">
          <span data-testid="kpi-secrets-redacted" className="text-lg font-bold text-[#0F172A]">
            {s ? s.secretsRedacted : 0}
          </span>
          <span className="text-xs font-medium text-slate-500">Redacted</span>
        </div>
      </div>
    </section>
  );
};
