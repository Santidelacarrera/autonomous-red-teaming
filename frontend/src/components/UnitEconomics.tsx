import { useState, type FormEvent } from "react";
import type { SimulationApi } from "../api/simulations";
import type { UnitEconomicsReport } from "../api/types";
import { MetricCard, Panel } from "./Panel";
import { ErrorState } from "./States";

const FIELDS = [
  ["monthly_price", "Monthly list price (USD)", ""],
  ["discount_percent", "Discount (%)", "0"],
  ["infrastructure_per_customer", "Monthly infrastructure per customer (USD)", ""],
  ["runs_per_customer", "Monthly runs per customer", ""],
  ["cost_per_run", "Cost per run (USD)", ""],
  ["support_hours_per_customer", "Monthly support hours per customer", ""],
  ["support_hourly_cost", "Fully loaded support cost per hour (USD)", ""],
  ["payment_fee_percent", "Payment processing fee (%)", ""],
  ["payment_fee_per_customer", "Monthly fixed payment fee per customer (USD)", ""],
  ["fixed_monthly_cost", "Fixed monthly operating costs (USD)", ""],
  ["paying_customers", "Paying customers", ""],
  ["target_margin_percent", "Target contribution margin (%)", "70"],
  ["acquisition_cost_per_customer", "Acquisition cost per customer (USD, optional)", ""],
  ["monthly_churn_percent", "Monthly customer churn (%, optional)", ""],
] as const;
const OPTIONAL = new Set(["acquisition_cost_per_customer", "monthly_churn_percent"]);
const COUNTS = new Set(["runs_per_customer", "paying_customers"]);
const usd = (value: string | null) => value === null ? "Unknown" : `$${value}`;

export function UnitEconomics({ api }: { readonly api: SimulationApi }) {
  const [context, setContext] = useState({ api, generation: 0 });
  if (context.api !== api) setContext({ api, generation: context.generation + 1 });
  return <UnitEconomicsForm key={context.generation} api={api} />;
}

function UnitEconomicsForm({ api }: { readonly api: SimulationApi }) {
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(FIELDS.map(([key, , initial]) => [key, initial])));
  const [report, setReport] = useState<UnitEconomicsReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const calculate = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true); setError(null); setReport(null);
    const scenario = Object.fromEntries(FIELDS.map(([key]) => [key, OPTIONAL.has(key) && !values[key] ? null : COUNTS.has(key) ? Number(values[key]) : values[key] ?? ""]));
    try { setReport(await api.unitEconomics(scenario)); }
    catch (reason: unknown) { setError(reason); }
    finally { setBusy(false); }
  };
  return <Panel title="Unit economics and break-even" eyebrow="PRIVATE SCENARIO · MONTHLY USD · NO CHARGES">
    <div className="inventory-import">
      <p>Enter your own costs and price assumptions. This calculation is not saved. Unknown costs need investigation; entering zero explicitly assumes there is no cost.</p>
      <details><summary>Configure a profitability scenario</summary>
        <form onSubmit={(event) => void calculate(event)}>
          <fieldset className="economics-fields" disabled={busy}>
            {FIELDS.map(([key, label]) => <label key={key} htmlFor={`economics-${key}`}>{label}<input id={`economics-${key}`} type="number" min={key === "monthly_price" ? "0.000001" : "0"} max={key.endsWith("percent") ? "100" : key === "support_hours_per_customer" ? "744" : COUNTS.has(key) ? "1000000" : "1000000000"} step={COUNTS.has(key) ? "1" : "0.000001"} required={!OPTIONAL.has(key)} value={values[key]} onChange={(event) => { setValues((previous) => ({ ...previous, [key]: event.target.value })); setReport(null); }} /></label>)}
          </fieldset>
          <button className="secondary-button" disabled={busy} type="submit">{busy ? "Calculating…" : "Calculate scenario"}</button>
        </form>
      </details>
      {error ? <ErrorState error={error} /> : null}
      {report ? <div role="region" aria-label="Unit economics results">
        <div className="metrics-grid">
          <MetricCard label="Contribution per customer" value={usd(report.contribution_per_customer)} detail={`${report.contribution_margin_percent ?? "unknown"}% after variable costs`} />
          <MetricCard label="Break-even customers" value={report.break_even_customers ?? "Unreachable"} detail="At these costs and price" accent="amber" />
          <MetricCard label="Monthly operating profit" value={usd(report.monthly_operating_profit)} detail={`Scenario revenue: ${usd(report.monthly_revenue)}`} accent="green" />
          <MetricCard label="Price for target margin" value={usd(report.minimum_list_price_for_target_margin)} detail="List price before the entered discount" accent="violet" />
        </div>
        <p>CAC payback: {report.cac_payback_months ?? "unknown"} months. Simplified contribution LTV: {usd(report.simplified_contribution_ltv)}. LTV/CAC: {report.ltv_to_cac ?? "unknown"}.</p>
        <div className="table-wrap"><table aria-label="Run volume sensitivity"><thead><tr><th>Run volume</th><th>Variable cost/customer</th><th>Contribution/customer</th><th>Monthly operating profit</th></tr></thead><tbody>{report.usage_sensitivity.map((row) => <tr key={row.run_volume_multiplier}><td>{row.run_volume_multiplier}×</td><td>{usd(row.variable_cost_per_customer)}</td><td>{usd(row.contribution_per_customer)}</td><td>{usd(row.monthly_operating_profit)}</td></tr>)}</tbody></table></div>
        <ul>{report.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>
      </div> : null}
    </div>
  </Panel>;
}
