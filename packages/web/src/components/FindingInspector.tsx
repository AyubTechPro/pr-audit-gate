import React from "react";
import type { AuditReport, Finding, Severity } from "../types";

interface FindingInspectorProps {
  report: AuditReport | null;
  finding: Finding | null;
}

const SEVERITY_STYLE: Record<Severity, string> = {
  CRITICAL: "border-red-200 bg-[#FEF2F2] text-[#DC2626]",
  HIGH: "border-amber-200 bg-amber-50 text-amber-700",
  MEDIUM: "border-slate-200 bg-slate-100 text-slate-700",
  LOW: "border-slate-200 bg-slate-50 text-slate-600"
};

function triggerDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

const DiffViewer: React.FC<{ diffText: string }> = ({ diffText }) => {
  const lines = diffText.split("\n");
  return (
    <div
      data-testid="remediation-diff-viewer"
      className="overflow-x-auto rounded-md border border-slate-200 bg-white font-mono text-[11px] leading-5"
    >
      {lines.map((line, idx) => {
        const isHeader = line.startsWith("---") || line.startsWith("+++") || line.startsWith("@@");
        const isAdded = !isHeader && line.startsWith("+");
        const isRemoved = !isHeader && line.startsWith("-");

        const rowClass = isHeader
          ? "bg-slate-50 text-slate-500 border-b border-slate-100"
          : isAdded
            ? "bg-[#ECFDF5] text-[#047857]"
            : isRemoved
              ? "bg-[#FEF2F2] text-[#B91C1C]"
              : "bg-white text-slate-700";

        return (
          <div key={idx} className={`whitespace-pre px-3 py-0.5 ${rowClass}`}>
            {line || " "}
          </div>
        );
      })}
    </div>
  );
};

export const FindingInspector: React.FC<FindingInspectorProps> = ({ report, finding }) => {
  const handleDownloadSarif = (): void => {
    if (!report) return;
    triggerDownload(
      `audit-report-${report.targetName}.sarif.json`,
      JSON.stringify(report.sarif, null, 2),
      "application/sarif+json"
    );
  };

  const handleDownloadJson = (): void => {
    if (!report) return;
    triggerDownload(
      `audit-report-${report.targetName}.json`,
      JSON.stringify(report, null, 2),
      "application/json"
    );
  };

  return (
    <aside
      aria-label="Finding Inspector and Remediation Diff"
      data-testid="finding-inspector"
      className="flex flex-col rounded-lg border border-slate-200 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04)]"
    >
      <div className="flex items-center justify-between gap-2 border-b border-slate-200 px-4 py-2.5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[#0F172A]">
          Finding Inspector &amp; Remediation Diff
        </h2>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={!report}
            onClick={handleDownloadSarif}
            data-testid="download-sarif-btn"
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-[11px] font-semibold text-[#0F172A] transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Download SARIF 2.1.0
          </button>
          <button
            type="button"
            disabled={!report}
            onClick={handleDownloadJson}
            data-testid="download-json-btn"
            className="rounded-md border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            JSON
          </button>
        </div>
      </div>

      {!report ? (
        <div className="px-5 py-12 text-center text-xs text-slate-500">
          Run an audit to inspect exploit proof and verified remediation patches.
        </div>
      ) : !finding ? (
        <div className="p-5">
          <div className="rounded-lg border border-emerald-200 bg-[#ECFDF5] p-4">
            <div className="font-mono text-xs font-bold uppercase tracking-wide text-[#059669]">
              All Security &amp; PG16 RLS Gates Passed
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-emerald-900">
              {report.targetName} passed TypeScript/SQL AST analysis, Python 3.12 AST analysis, and{" "}
              {report.summary.rlsTablesIsolated}/{report.summary.rlsTablesTotal} live PostgreSQL 16
              cross-tenant isolation probes with 0 findings.
            </p>
            <div className="mt-3 grid grid-cols-2 gap-2 font-mono text-[11px] text-emerald-800">
              <div className="rounded border border-emerald-200 bg-white px-2.5 py-1.5">
                Exit Code: 0 (Merge Allowed)
              </div>
              <div className="rounded border border-emerald-200 bg-white px-2.5 py-1.5">
                SARIF 2.1.0: 0 Alerts
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-3.5 p-4">
          {/* Header Metadata */}
          <div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className={`inline-flex rounded border px-2 py-0.5 font-mono text-[11px] font-bold ${SEVERITY_STYLE[finding.severity]}`}
              >
                {finding.severity}
              </span>
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-700">
                {finding.ruleId}
              </span>
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-600">
                {finding.cwe}
              </span>
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] uppercase text-slate-600">
                {finding.engine}
              </span>
            </div>
            <h3 className="mt-2 text-sm font-semibold leading-snug text-[#0F172A]">
              {finding.title}
            </h3>
            <div className="mt-1 font-mono text-xs text-slate-500">
              {finding.file}:{finding.line}:{finding.column}
            </div>
          </div>

          {/* Exploit Proof */}
          <div className="rounded-md border border-red-200 bg-[#FEF2F2] px-3 py-2.5">
            <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#DC2626]">
              Exploit Proof
            </div>
            <p className="mt-1 text-xs leading-relaxed text-red-950">{finding.exploitProof}</p>
          </div>

          {/* Redacted Source Snippet */}
          <div>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-slate-500">
                Redacted Source Context
              </span>
              <span className="font-mono text-[10px] text-slate-400">Secrets scrubbed</span>
            </div>
            <pre className="overflow-x-auto rounded-md border border-slate-200 bg-[#F8FAFC] px-3 py-2 font-mono text-[11px] text-[#0F172A]">
              {finding.codeSnippet}
            </pre>
          </div>

          {/* Grounded Unified Remediation Diff */}
          <div>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#059669]">
                Verified Remediation Diff
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                {report.summary.providerMode}
              </span>
            </div>
            <DiffViewer diffText={finding.remediationDiff ?? "No diff generated"} />
            <p className="mt-2 text-xs leading-relaxed text-slate-600">
              <span className="font-semibold text-[#0F172A]">Fix Guidance:</span>{" "}
              {finding.remediationSummary}
            </p>
          </div>
        </div>
      )}
    </aside>
  );
};
