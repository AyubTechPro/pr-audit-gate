import React from "react";
import type { RlsMatrixReport } from "../types";

interface RlsMatrixProps {
  matrix: RlsMatrixReport | null;
}

const CellBadge: React.FC<{ ok: boolean; okLabel: string; failLabel: string }> = ({
  ok,
  okLabel,
  failLabel
}) => (
  <span
    className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
      ok
        ? "border-emerald-200 bg-[#ECFDF5] text-[#059669]"
        : "border-red-200 bg-[#FEF2F2] text-[#DC2626]"
    }`}
  >
    {ok ? okLabel : failLabel}
  </span>
);

export const RlsMatrix: React.FC<RlsMatrixProps> = ({ matrix }) => {
  return (
    <section
      aria-label="Live PostgreSQL 16 RLS Matrix"
      className="rounded-lg border border-slate-200 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04)]"
      data-testid="rls-matrix"
    >
      <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5">
        <div className="min-w-0">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#0F172A]">
            Live PostgreSQL 16 RLS Table Matrix
          </h2>
          <p className="mt-0.5 truncate text-[11px] text-slate-500">
            Ephemeral non-superuser migration + 6 cross-tenant probes ({matrix?.roleUsed ?? "rls_probe_role"}, timeout {matrix?.statementTimeoutMs ?? 2000}ms)
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1.5 font-mono text-[11px]">
          {matrix?.executed ? (
            <>
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-slate-700">
                PG {matrix.postgresVersion}
              </span>
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-slate-600">
                {matrix.durationMs}ms
              </span>
            </>
          ) : (
            <span className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-amber-700">
              {matrix?.error ? "Sandbox Blocked" : "Pending"}
            </span>
          )}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 bg-[#F8FAFC] font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              <th className="px-4 py-2">Table</th>
              <th className="px-2 py-2">RLS</th>
              <th className="px-2 py-2">Force</th>
              <th className="px-2 py-2">Anon</th>
              <th className="px-2 py-2">Read</th>
              <th className="px-2 py-2">Write</th>
              <th className="px-3 py-2 text-right">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {!matrix || matrix.tables.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-4 text-center text-xs text-slate-500">
                  {matrix?.error ?? "Run an audit to execute live PostgreSQL 16 isolation probes."}
                </td>
              </tr>
            ) : (
              matrix.tables.map((row) => {
                const anonBlocked = row.anonSelectBlocked && row.anonInsertBlocked;
                const writeBlocked =
                  row.crossTenantInsertBlocked &&
                  row.crossTenantUpdateBlocked &&
                  row.crossTenantDeleteBlocked;
                const isolated = row.status === "ISOLATED";

                return (
                  <tr
                    key={row.table}
                    data-testid={`rls-row-${row.table}`}
                    className="hover:bg-slate-50/80"
                  >
                    <td className="px-4 py-2 font-mono text-xs font-semibold text-[#0F172A]">
                      {row.table}
                    </td>
                    <td className="px-2 py-2">
                      <CellBadge ok={row.rlsEnabled} okLabel="ON" failLabel="OFF" />
                    </td>
                    <td className="px-2 py-2">
                      <CellBadge ok={row.forceRls} okLabel="YES" failLabel="NO" />
                    </td>
                    <td className="px-2 py-2">
                      <CellBadge ok={anonBlocked} okLabel="DENIED" failLabel="LEAK" />
                    </td>
                    <td className="px-2 py-2">
                      <CellBadge ok={row.crossTenantSelectBlocked} okLabel="SAFE" failLabel="LEAK" />
                    </td>
                    <td className="px-2 py-2">
                      <CellBadge ok={writeBlocked} okLabel="SAFE" failLabel="BREACH" />
                    </td>
                    <td className="px-3 py-2 text-right">
                      <span
                        className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold ${
                          isolated
                            ? "border-emerald-200 bg-[#ECFDF5] text-[#059669]"
                            : "border-red-200 bg-[#FEF2F2] text-[#DC2626]"
                        }`}
                      >
                        {row.status}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
