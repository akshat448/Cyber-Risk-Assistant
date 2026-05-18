"""
run_all_baselines.py
--------------------
Runs all three Phase 0 baselines and produces a side-by-side comparison.

This is the evaluation output for Phase 0. It shows:
  1. How the top-5 list changes as we add each signal
  2. Which vulnerabilities each baseline fails to surface
  3. Rank correlation between baselines (Spearman's rho)
  4. A concrete example of baseline failure: a high-CVSS low-context
     vuln that 0A ranks #1 but the context-aware system deprioritises

Run with: python run_all_baselines.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import pandas as pd
from scipy import stats

import baselines.baseline_0a_cvss_only           as b0a
import baselines.baseline_0b_cvss_exposure        as b0b
import baselines.baseline_0c_cvss_exposure_exploit as b0c


def rank_correlation(top5_a: pd.DataFrame, top5_b: pd.DataFrame,
                     label_a: str, label_b: str) -> None:
    """
    Compute overlap and Spearman rank correlation on shared CVEs.
    Spearman rho = 1.0 means identical ordering, 0 = no correlation.
    """
    cves_a = list(top5_a["cve"])
    cves_b = list(top5_b["cve"])
    shared  = set(cves_a) & set(cves_b)

    print(f"\n  {label_a} vs {label_b}:")
    print(f"    Shared CVEs in top-5: {len(shared)}/5 → {list(shared)}")

    if len(shared) >= 3:
        ranks_a = [cves_a.index(c)+1 for c in shared]
        ranks_b = [cves_b.index(c)+1 for c in shared]
        rho, pval = stats.spearmanr(ranks_a, ranks_b)
        print(f"    Spearman ρ (on shared): {rho:.3f}  (p={pval:.3f})")
    else:
        print(f"    Not enough shared CVEs to compute rank correlation")


def print_comparison_table(results: dict) -> None:
    """Side-by-side table: which CVE / asset ended up at each rank."""
    print("\n" + "="*80)
    print("PHASE 0 — BASELINE COMPARISON TABLE")
    print("="*80)
    header = f"{'Rank':<6} | {'0A CVSS Only':<35} | {'0B +Exposure':<35} | {'0C +Exploit':<35}"
    print(header)
    print("-" * len(header))

    max_rows = max(len(df) for df in results.values())
    for i in range(max_rows):
        row_parts = [f"{i+1:<6}"]
        for df in results.values():
            if i < len(df):
                r = df.iloc[i]
                cell = f"{r['asset_name'][:18]} | {r['cve'][-12:]}"
            else:
                cell = "(none)"
            row_parts.append(f" {cell:<35}")
        print("|".join(row_parts))


def highlight_failures(results: dict) -> None:
    """
    Find the most dramatic failure: a vuln that 0A ranks #1 but which
    has zero threat intel matches, no ransomware assoc, not internet-exposed.
    This is the concrete argument for why CVSS-only is inadequate.
    """
    print("\n" + "="*80)
    print("PHASE 0 — BASELINE FAILURE ANALYSIS")
    print("="*80)

    top_0a = results["0A"].iloc[0]
    print(f"\nBaseline 0A ranks this #1:")
    print(f"  {top_0a['asset_name']} — {top_0a['cve']}")
    print(f"  CVSS: {top_0a['cvss']}")
    print(f"  Internet exposed: {top_0a.get('exposed', '?')}")
    print(f"  Ransomware campaign: {top_0a.get('ransomware_any', '?')}")
    print(f"  Threat intel matches: {top_0a.get('ti_match', 0)}")
    print(f"  Business service: {top_0a.get('business_service', '?')}")
    print(f"  Revenue impact: {top_0a.get('revenue_impact', '?')}")
    print(f"  EDR installed: {top_0a.get('edr_installed', '?')}")

    print("\nWhy this is wrong:")
    concerns = []
    if not top_0a.get("exposed"):
        concerns.append("Asset is NOT internet-facing — attacker needs prior access")
    if not top_0a.get("ransomware_any"):
        concerns.append("No active ransomware campaign targeting this CVE")
    if top_0a.get("ti_match", 0) == 0:
        concerns.append("Zero threat intelligence matches — no known active exploitation")
    if top_0a.get("revenue_impact") in ["Low", "Medium", None]:
        concerns.append(f"Revenue impact is {top_0a.get('revenue_impact')} — low blast radius")
    if top_0a.get("is_stale"):
        concerns.append(f"Asset is stale (last seen {top_0a.get('last_seen_days')} days ago)")
    for c in concerns:
        print(f"  • {c}")
    if not concerns:
        print("  (0A happened to get this one right — check other ranks)")

    # Now find the best contextual candidate that 0A missed
    top_0c = results["0C"]
    for _, row in top_0c.iterrows():
        if row["cve"] not in list(results["0A"]["cve"]):
            print(f"\nThis CVE was missed by 0A but surfaces in 0C:")
            print(f"  {row['asset_name']} — {row['cve']}")
            print(f"  CVSS: {row['cvss']}  (lower than 0A's #1)")
            print(f"  Internet exposed: {row.get('exposed')}")
            print(f"  Ransomware campaign: {row.get('ransomware_any')}")
            print(f"  Threat actor: {row.get('threat_actors')}")
            print(f"  Business service: {row.get('business_service')}")
            print(f"  Revenue impact: {row.get('revenue_impact')}")
            print(f"  This is the more dangerous finding despite the lower CVSS.")
            break


def main():
    print("Running Phase 0 baselines...\n")

    top5_0a = b0a.run(verbose=False)
    top5_0b = b0b.run(verbose=False)
    top5_0c = b0c.run(verbose=False)

    results = {"0A": top5_0a, "0B": top5_0b, "0C": top5_0c}

    print_comparison_table(results)

    print("\n" + "="*80)
    print("RANK CORRELATION ANALYSIS")
    print("="*80)
    rank_correlation(top5_0a, top5_0b, "0A (CVSS)", "0B (CVSS+Exposure)")
    rank_correlation(top5_0b, top5_0c, "0B (CVSS+Exposure)", "0C (+Exploit)")
    rank_correlation(top5_0a, top5_0c, "0A (CVSS)", "0C (+Exploit)")

    highlight_failures(results)

    print("\n" + "="*80)
    print("SIGNALS USED PER BASELINE")
    print("="*80)
    signals = {
        "Signal": ["CVSS base score", "Internet exposure", "Exploit availability",
                   "Threat intel match", "Ransomware association", "Business criticality",
                   "Missing EDR", "Exploit maturity", "KEV catalog"],
        "0A CVSS-Only":     ["✓", "✗", "✗", "✗", "✗", "✗", "✗", "✗", "✗"],
        "0B +Exposure":     ["✓", "✓", "✗", "✗", "✗", "✗", "✗", "✗", "✗"],
        "0C +Exploit":      ["✓", "✓", "✓", "✗", "✗", "✗", "✗", "✗", "✗"],
        "Phase 1 (target)": ["✓", "✓", "✓", "✓", "✓", "✓", "✓", "✓", "✓"],
    }
    sig_df = pd.DataFrame(signals)
    print(sig_df.to_string(index=False))

    print("\n[Phase 0 complete. These baselines form the evaluation floor for Phase 1.]")


if __name__ == "__main__":
    main()