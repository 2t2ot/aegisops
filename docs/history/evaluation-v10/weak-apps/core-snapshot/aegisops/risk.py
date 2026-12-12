"""Risk in money (v10): expected-loss RANGES per attack path.

Methodology (transparent, falsifiable):
  expected_loss = records_at_risk × per_record_cost × exploitation_likelihood

- per_record_cost: IBM Cost of a Data Breach Report 2024 — global average
  breach cost $4.88M; average per-record cost $169 (cite: IBM Security,
  "Cost of a Data Breach Report 2024"). We use the per-record figure
  because it scales with estate size; the global average is shown for
  context only.
- records_at_risk: a RANGE supplied by the operator (demo default:
  observed enumerable records in probe evidence as the low end, and an
  explicit SMB-scale assumption as the high end). Never a point claim.
- exploitation_likelihood: banded by attack-path entry privilege and
  blast radius (unauthenticated short paths exploit more readily).

Every output is labeled ESTIMATE with its inputs printed. These are
planning figures for prioritization, not actuarial predictions.
"""

IBM_EDITION = "IBM Cost of a Data Breach Report 2024"
IBM_PER_RECORD_USD = 169
IBM_GLOBAL_AVERAGE_USD = 4_880_000

LIKELIHOOD_BANDS = {
    # entry privilege -> (low, high) annual exploitation likelihood band
    "unauthenticated": (0.20, 0.60),
    "any-account": (0.10, 0.35),
    "victim-interaction": (0.05, 0.25),
}


def likelihood_band(path):
    low, high = LIKELIHOOD_BANDS.get(path.get("entry", "unauthenticated"), (0.05, 0.3))
    # Blast radius nudges within the band: severe short paths sit higher.
    radius = path.get("blast_radius", 50)
    if radius >= 80:
        return (round(low + (high - low) * 0.4, 3), high)
    if radius <= 30:
        return (low, round(low + (high - low) * 0.6, 3))
    return (low, high)


def expected_loss_range(path, records_low, records_high,
                        per_record=IBM_PER_RECORD_USD):
    """Expected-loss range (USD) for one attack path. Pure arithmetic."""
    if records_low < 0 or records_high < records_low:
        raise ValueError("records range must satisfy 0 <= low <= high")
    p_low, p_high = likelihood_band(path)
    return {
        "low_usd": round(records_low * per_record * p_low),
        "high_usd": round(records_high * per_record * p_high),
        "records": [records_low, records_high],
        "per_record_usd": per_record,
        "likelihood": [p_low, p_high],
        "basis": IBM_EDITION,
        "label": "ESTIMATE — planning range, not a prediction",
    }


def estate_risk(paths, records_low, records_high):
    """Per-path ranges + estate total (paths overlap; total is an upper
    planning bound, labeled as such — summing paths double-counts shared
    records, so the estate figure uses the single worst path as the floor
    and the capped sum as the ceiling)."""
    rows = []
    for p in paths:
        r = expected_loss_range(p, records_low, records_high)
        rows.append({"impact": p["impact"], "entry": p["entry"],
                     "blast_radius": p["blast_radius"],
                     "checks": p["checks"], **r})
    if not rows:
        return {"paths": [], "estate": None}
    worst = max(rows, key=lambda r: r["high_usd"])
    capped_sum = min(sum(r["high_usd"] for r in rows), IBM_GLOBAL_AVERAGE_USD)
    return {
        "paths": rows,
        "estate": {
            "low_usd": worst["low_usd"],
            "high_usd": capped_sum,
            "note": ("Estate range: worst-path floor to capped sum ceiling "
                     "(paths overlap on records; ceiling capped at the IBM "
                     "2024 global average breach cost). ESTIMATE."),
        },
        "methodology": (
            f"records_at_risk × ${IBM_PER_RECORD_USD}/record ({IBM_EDITION}) "
            "× exploitation-likelihood band by entry privilege. "
            "Ranges only — never point claims."),
    }


def render_risk_markdown(risk):
    if not risk or not risk.get("paths"):
        return "## Risk in money (estimate)\n\nNo attack paths to price.\n"
    lines = ["## Risk in money — expected-loss ranges (ESTIMATE)", "",
             risk["methodology"], "",
             "| Impact | Blast | Records | Likelihood | Expected loss (USD/yr) |",
             "|---|---:|---:|---:|---:|"]
    for r in risk["paths"][:10]:
        lines.append(f"| {r['impact']} | {r['blast_radius']} | "
                     f"{r['records'][0]:,}–{r['records'][1]:,} | "
                     f"{r['likelihood'][0]:.0%}–{r['likelihood'][1]:.0%} | "
                     f"${r['low_usd']:,} – ${r['high_usd']:,} |")
    est = risk["estate"]
    lines += ["", f"**Estate planning range: ${est['low_usd']:,} – ${est['high_usd']:,}/yr** "
              f"({est['note']})", ""]
    return "\n".join(lines)
