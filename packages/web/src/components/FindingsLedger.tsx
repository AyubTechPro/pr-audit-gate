import React, { useMemo, useState } from "react";
import type { AuditReport, Finding, Severity } from "../types";

interface FindingsLedgerProps {
  report: AuditReport | null;
  selectedFindingId: string | null;
  onSelectFinding: (finding: Finding) => void;
}

const SEVERITY_PILL: Record<Severity, string> = {
  CRITICAL: "border-red-200 bg-[#FEF2F2] text-[#DC2626]",
  HIGH: "border-amber-200 bg-amber-50 text-amber-700",
  MEDIUM: "border-slate-200 bg-slate-100 text-slate-700",
  LOW: "border-slate-200 bg-slate-50 text-slate-600"
};

const ENGINE_TAG: Record<Finding["engine"], string> = {
  "ts-ast": "TS-AST",
  "sql-ddl": "SQL-DDL",
  "py-ast": "PY-AST",
  "pg16-rls": "PG16-RLS",
  "prompt-guard": "PROMPT"
};

export const FindingsLedger: React.FC<FindingsLedgerProps> = ({
  report,
  selectedFindingId,
  onSelectFinding
}) => {
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");

  const findings = useMemo(() => {
    const list = report?.findings ?? [];
    if (severityFilter === "ALL") {
      return list;
    }
    return list.filter((f) => f.severity === severityFilter);
  }, [report, severityFilter]);

  return (
    <section
      aria-label="Findings List"
      className="flex flex-col rounded-lg border border-slate-200 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04)]"
      data-testid="findings-ledger"
    >
      <div className="flex items-center justify-between gap-2 border-b border-slate-200 px-4 py-2.5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[#0F172A]">
          Security Findings ({findings.length})
        </h2>
        <div className="flex items-center gap-1">
          {(["ALL", "CRITICAL", "HIGH", "MEDIUM"] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-medium transition ${
                severityFilter === sev
                  ? "bg-[#0F172A] text-white"
                  : "bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-[#0F172A]"
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {!report ? (
        <div className="px-4 py-10 text-center text-xs text-slate-500">
          Select a target fixture and run an audit to inspect deterministic findings.
        </div>
      ) : findings.length === 0 ? (
        <div
          data-testid="findings-empty-state"
          className="px-4 py-10 text-center font-mono text-xs font-medium text-[#059669]"
        >
          0 security, RLS, or production-readiness defects found for {report.targetName}. Merge gate PASSED.
        </div>
      ) : (
        <div className="max-h-[430px] divide-y divide-slate-100 overflow-y-auto">
          {findings.map((finding) => {
            const active = finding.id === selectedFindingId;
            return (
              <button
                key={finding.id}
                type="button"
                data-testid={`finding-row-${finding.ruleId}`}
                onClick={() => onSelectFinding(finding)}
                className={`block w-full border-l-2 px-4 py-2.5 text-left transition ${
                  active
                    ? "border-l-[#0F172A] bg-slate-50"
                    : "border-l-transparent bg-white hover:bg-slate-50/70"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span
                      className={`inline-flex shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${SEVERITY_PILL[finding.severity]}`}
                    >
                      {finding.severity}
                    </span>
                    <span className="shrink-0 rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-700">
                      {finding.cwe}
                    </span>
                    <span className="shrink-0 rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                      {ENGINE_TAG[finding.engine]}
                    </span>
                    {finding.suppressionBlocked && (
                      <span className="shrink-0 rounded border border-red-200 bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#DC2626]">
                        ANTI-BYPASS
                      </span>
                    )}
                  </div>
                  <span className="truncate font-mono text-[11px] text-slate-500">
                    {finding.file}:{finding.line}
                  </span>
                </div>
                <div className="mt-1 truncate text-xs font-semibold text-[#0F172A]">
                  {finding.title}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
};
