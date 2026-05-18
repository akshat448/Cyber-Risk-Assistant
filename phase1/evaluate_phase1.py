"""
phase1/evaluate_phase1.py
--------------------------
Evaluation of Phase 1 scoring against:
  (a) Phase 0 baselines (rank correlation)
  (b) Manual expert ranking (calibration check)

This script produces the evaluation metrics that justify the Phase 1 system.

MANUAL RANKING RATIONALE (README Q3)
======================================
We manually ranked 15 vulnerabilities by applying SSVC decision logic:
  1. Any CVE with weaponised exploit + internet exposure + ransomware → top tier
  2. Any CVE in CISA KEV → high tier
  3. Critical revenue impact + internet exposed → high tier
  4. Internal-only, no exploit, low impact → low tier

This produces a reference ordering that we compare against the model's output
using Spearman rank correlation (ρ). Target: ρ > 0.85.

Output:
  - Spearman ρ (Phase 0 vs Phase 1) for each baseline
  - Spearman ρ (Phase 1 vs manual) — the key calibration metric
  - Summary table of what changed between baselines
"""

import sys, logging
import pandas as pd
from pathlib import Path
from scipy import stats

sys.path.insert(0, str(Path(__file__).parent.parent))

from utils.scorer_phase1 import run_phase1_scoring
from utils.kev_fetcher   import enrich_with_kev
from utils.data_loader   import build_master_df, deduplicate_top5

import baselines.baseline_0a_cvss_only           as b0a
import baselines.baseline_0b_cvss_exposure        as b0b
import baselines.baseline_0c_cvss_exposure_exploit as b0c

logging.basicConfig(level=logging.WARNING)

# ─── Manual reference ranking ────────────────────────────────────────────────
# 15 vulnerabilities hand-picked to cover all score tiers.
# Rank 1 = most dangerous, 15 = least.
# Rationale for each documented below.
MANUAL_RANKING = {
    # Rank: (CVE, brief rationale)
    1:  ("CVE-2024-21762",  "Fortinet RCE, weaponised, CrimsonJackal, ransomware, UAE fintech target"),
    2:  ("CVE-2024-55591",  "Fortinet auth bypass, same campaign, doubles the attack chain"),
    3:  ("CVE-SYN-2026-0002","API auth bypass, payment gateway, CVSS 9.6, active PoC, PCI scope"),
    4:  ("CVE-SYN-2026-0001","Portal RCE, internet-facing, CVSS 9.8, ShadowMint weaponised"),
    5:  ("CVE-2023-4966",   "Citrix NetScaler, CISA KEV, IronVeil, ALPHV/BlackCat ransomware"),
    6:  ("CVE-2024-27198",  "TeamCity auth bypass, SilentForge, CI/CD secrets, KEV confirmed"),
    7:  ("CVE-2023-22527",  "Confluence OGNL RCE, RedMantis, ransomware, CVSS 10"),
    8:  ("CVE-2024-23897",  "Jenkins file read, SilentForge, CISA KEV, CI/CD secrets"),
    9:  ("CVE-SYN-2026-0011","API admin exposure, WinterViper, payment fraud focus"),
    10: ("CVE-2023-22518",  "Confluence auth, CVSS 10 but Medium revenue, no active campaign now"),
    11: ("CVE-2024-6387",   "regreSSHion OpenSSH, CVSS 8.1, exploit exists but noisy/hard"),
    12: ("CVE-2024-21410",  "Exchange NTLM relay, KEV, but internal asset, auth required"),
    13: ("CVE-SYN-2025-0123","Legacy OS, no EDR, but not directly internet-exposed"),
    14: ("CVE-SYN-2024-0001","Windows 2012 EOL, no patch, internal only"),
    15: ("CVE-SYN-2025-0182","TLS config weakness, medium CVSS, no active exploit"),
}


def compute_full_ranking(scorer_fn) -> list[str]:
    """Run a scoring function and return all CVEs in ranked order."""
    df = scorer_fn(verbose=False)
    # return list(df["cve"])
    return list(pd.Series(df["cve"]).drop_duplicates())


def rank_correlation_full(ranking_a: list, ranking_b: list,
                           label_a: str, label_b: str) -> float:
    """
    Compute Spearman ρ on all CVEs shared between two rankings.
    Returns ρ value.
    """
    shared = [c for c in ranking_a if c in ranking_b]
    if len(shared) < 3:
        print(f"  {label_a} vs {label_b}: only {len(shared)} shared — insufficient for ρ")
        return float("nan")

    ranks_a = [ranking_a.index(c)+1 for c in shared]
    ranks_b = [ranking_b.index(c)+1 for c in shared]
    rho, pval = stats.spearmanr(ranks_a, ranks_b)
    print(f"  {label_a} vs {label_b}: ρ={rho:.3f}, p={pval:.4f}, n={len(shared)} shared CVEs")
    return rho


def evaluate_vs_manual(phase1_ranked: list[str]) -> float:
    """
    Compare Phase 1 ranking against the manual expert ranking.
    Only computes on CVEs present in both lists.
    """
    manual_cves = [v for _, (v, _) in sorted(MANUAL_RANKING.items())]
    shared = [c for c in manual_cves if c in phase1_ranked]

    if len(shared) < 5:
        print(f"  ⚠ Only {len(shared)} manual CVEs found in Phase 1 output — check CVE IDs")
        # Show which manual CVEs are missing
        missing = [c for c in manual_cves if c not in phase1_ranked]
        for c in missing:
            print(f"    Missing from Phase 1: {c}")
        return float("nan")

    manual_ranks  = [manual_cves.index(c)+1 for c in shared]
    phase1_ranks  = [phase1_ranked.index(c)+1 for c in shared]
    rho, pval     = stats.spearmanr(manual_ranks, phase1_ranks)

    print(f"\n  Manual expert vs Phase 1: ρ={rho:.3f}, p={pval:.4f}, n={len(shared)} CVEs")
    if rho >= 0.85:
        print(f"  ✓ Target met (ρ > 0.85) — scoring model is well-calibrated")
    else:
        print(f"  ✗ Below target — review weight table in scorer_phase1.py")

    # Show disagreements (where rank difference > 3)
    print(f"\n  Largest rank disagreements:")
    diffs = [(shared[i], manual_ranks[i], phase1_ranks[i],
              abs(manual_ranks[i] - phase1_ranks[i])) for i in range(len(shared))]
    diffs.sort(key=lambda x: -x[3])
    for cve, mr, p1r, diff in diffs[:5]:
        print(f"    {cve}: manual={mr}, phase1={p1r}, diff={diff}")

    return rho


# def full_top_n_ranking(n: int = 30) -> list[str]:
#     """Get Phase 1 ranking for top-N vulns (for manual correlation computation)."""
#     from utils.data_loader import build_master_df, deduplicate_top5
#     from utils.kev_fetcher import enrich_with_kev
#     from utils.threat_report_parser import parse_threat_report
#     from utils.scorer_phase1 import score_row

#     master = build_master_df()
#     master, _ = enrich_with_kev(master)
#     report = parse_threat_report()
#     cve_index = report["cve_index"]

#     scores = []
#     for _, row in master.iterrows():
#         s, _ = score_row(row, cve_index)
#         scores.append(s)
#     master["risk_score"] = scores
#     master = master.sort_values("risk_score", ascending=False)
#     return list(master["cve"].head(n))
def full_top_n_ranking(n: int = 30) -> list[str]:
    """
    Build a FULL ranked Phase 1 list using the new
    CVE+campaign deduplication logic.

    This is used for:
      - manual calibration
      - Spearman correlation
      - disagreement analysis
    """
    from utils.data_loader import (
        build_master_df,
        deduplicate_top5
    )
    from utils.kev_fetcher import enrich_with_kev
    from utils.threat_report_parser import parse_threat_report
    from utils.scorer_phase1 import score_row
    # ── Build master dataset ──────────────────────────────────────────
    master = build_master_df()
    # ── KEV enrichment ────────────────────────────────────────────────
    master, _ = enrich_with_kev(master)
    # ── MDR advisory parsing ──────────────────────────────────────────
    report = parse_threat_report()
    cve_index = report["cve_index"]
    # ── Score ALL rows ────────────────────────────────────────────────
    scores = []
    evidence = []
    for _, row in master.iterrows():
        s, ev = score_row(row, cve_index)
        scores.append(s)
        evidence.append(ev)
    master["risk_score"] = scores
    master["evidence"] = evidence
    # ── Sort descending ───────────────────────────────────────────────
    master = master.sort_values(
        "risk_score",
        ascending=False
    )
    # ── Apply NEW deduplication logic ────────────────────────────────
    ranked_df = deduplicate_top5(
        master,
        score_col="risk_score",
        top_n=n
    )
    # ── Return CVE ranking ───────────────────────────────────────────
    # return list(ranked_df["cve"])
    return list(ranked_df["cve"].drop_duplicates())

def run():
    print("\n" + "="*70)
    print("PHASE 1 — EVALUATION REPORT")
    print("="*70)

    # Phase 0 top-5 CVEs
    top5_0a = b0a.run(verbose=False)
    top5_0b = b0b.run(verbose=False)
    top5_0c = b0c.run(verbose=False)
    top5_p1, _ = run_phase1_scoring(verbose=False)

    cves_0a = list(top5_0a["cve"])
    cves_0b = list(top5_0b["cve"])
    cves_0c = list(top5_0c["cve"])
    cves_p1 = list(top5_p1["cve"])

    print("\n─── TOP-5 COMPARISON ─────────────────────────────────────────────────")
    header = f"{'Rank':<6} {'0A CVSS':^30} {'0B +Exp':^30} {'0C +Expl':^30} {'Phase1':^30}"
    print(header)
    print("─" * len(header))
    for i in range(5):
        row = [f"{i+1:<6}"]
        for lst in [cves_0a, cves_0b, cves_0c, cves_p1]:
            cell = lst[i] if i < len(lst) else "(none)"
            row.append(f"{cell:^30}")
        print("".join(row))

    print("\n─── RANK CORRELATION (top-5 shared CVEs) ──────────────────────────────")
    rank_correlation_full(cves_0a, cves_p1, "0A(CVSS)", "Phase1")
    rank_correlation_full(cves_0b, cves_p1, "0B(+Exp)", "Phase1")
    rank_correlation_full(cves_0c, cves_p1, "0C(+Expl)", "Phase1")

    print("\n─── CVEs NEWLY SURFACED BY PHASE 1 ────────────────────────────────────")
    all_baseline = set(cves_0a + cves_0b + cves_0c)
    new_in_p1 = [c for c in cves_p1 if c not in all_baseline]
    if new_in_p1:
        for c in new_in_p1:
            row = top5_p1[top5_p1["cve"] == c].iloc[0]
            print(f"  {c}: score={row['risk_score']:.1f}, "
                  f"actor={row.get('threat_actors','?')}, "
                  f"rw={'YES' if row.get('ransomware_any') else 'No'}")
    else:
        print("  No new CVEs (baselines already covered the top-5)")

    print("\n─── MANUAL EXPERT CALIBRATION ──────────────────────────────────────────")
    print("  Manual ranking of 15 CVEs by SSVC decision logic:")
    for rank, (cve, rationale) in sorted(MANUAL_RANKING.items()):
        in_p1 = "✓" if cve in cves_p1 else " "
        print(f"    {rank:2d}. [{in_p1}] {cve:30s} — {rationale[:50]}")

    full_ranked = full_top_n_ranking(n=30)
    rho = evaluate_vs_manual(full_ranked)

    print(f"\n─── SUMMARY ────────────────────────────────────────────────────────────")
    print(f"  Manual calibration ρ : {rho:.3f}  ({'PASS ✓' if rho >= 0.85 else 'NEEDS TUNING ✗'})")
    print(f"  Phase1 vs 0A overlap : {len(set(cves_0a) & set(cves_p1))}/5 CVEs shared")
    print(f"  Phase1 vs 0C overlap : {len(set(cves_0c) & set(cves_p1))}/5 CVEs shared")
    print(f"  New CVEs in Phase1   : {len(new_in_p1)} (not in any baseline)")
    print(f"\n  Interpretation:")
    print(f"  Low overlap with 0A = Phase 1 significantly changes prioritisation.")
    print(f"  High ρ with manual  = the changes are in the right direction.")
    print(f"  Both are required to claim Phase 1 is better than Phase 0.")


if __name__ == "__main__":
    run()