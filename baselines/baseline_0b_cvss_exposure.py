"""
baseline_0b_cvss_exposure.py
-----------------------------
BASELINE 0B — CVSS + Internet Exposure Filter

Step up from 0A: filter to internet-exposed assets first, then rank by CVSS.
This is common practice at organisations that do "attack surface reduction."

Still missing: threat intel matching, business criticality, EDR gaps,
ransomware association, exploit maturity.

Purpose in the evaluation:
  - Shows the marginal gain of adding one context signal (exposure)
  - Demonstrates that exposure alone is necessary but not sufficient
  - Expected to beat 0A on precision but still miss business-critical ordering
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
from utils.data_loader import build_master_df, format_risk_entry, deduplicate_top5


INTERNET_EXPOSURE_MULTIPLIER = 1.5   # documented, not magic


def score_cvss_exposure(df: pd.DataFrame) -> pd.DataFrame:
    """
    Scoring:
      base  = CVSS score
      bonus = 50% multiplier if internet-exposed
    
    Design rationale:
      FIRST.org's CVSS guidance states attack vector (network vs local)
      is the primary environmental modifier. Applying a multiplier here
      mirrors the intent of the CVSS Environmental Score's Modified Attack
      Vector component, without requiring full env score calculation.
    """
    df = df.copy()
    exposure_mult = df["exposed"].map({True: INTERNET_EXPOSURE_MULTIPLIER, False: 1.0})
    df["risk_score"] = df["cvss"] * exposure_mult
    df["score_breakdown"] = df.apply(
        lambda r: f"CVSS {r['cvss']} × {'1.5 (internet)' if r['exposed'] else '1.0 (internal)'}",
        axis=1
    )
    return df


def run(verbose: bool = True) -> pd.DataFrame:
    master = build_master_df()
    scored = score_cvss_exposure(master)
    top5   = deduplicate_top5(scored, score_col="risk_score")

    if verbose:
        print("\n" + "="*60)
        print("BASELINE 0B — CVSS + INTERNET EXPOSURE")
        print("Ranking logic: CVSS × 1.5 if internet-exposed, else CVSS × 1.0")
        print("="*60 + "\n")

        for rank, (_, row) in enumerate(top5.iterrows(), start=1):
            print(format_risk_entry(rank, row, score_col="risk_score", label="CVSS+Exposure"))
            print(f"  Score breakdown: {row['score_breakdown']}")
            ignored = []
            if row.get("ransomware_any"):
                ignored.append("ransomware campaign active")
            if not row.get("edr_installed"):
                ignored.append("no EDR on asset")
            if row.get("ti_match", 0) > 0:
                ignored.append(f"threat actor match ({row['threat_actors']})")
            if row.get("revenue_score", 0) >= 3:
                ignored.append("Critical/High revenue impact service")
            if ignored:
                print(f"  ⚠ Still ignoring: {', '.join(ignored)}")
            print()

        print("\n--- SUMMARY TABLE (CVSS + Exposure) ---")
        summary = top5[["asset_name", "cve", "cvss", "severity", "exposed",
                          "ransomware_any", "ti_match", "business_service",
                          "revenue_impact", "risk_score", "score_breakdown"]].copy()
        summary["exposed"]        = summary["exposed"].map({True: "YES", False: "No"})
        summary["ransomware_any"] = summary["ransomware_any"].map({True: "YES", False: "No"})
        print(summary.to_string(index=False))

    return top5


if __name__ == "__main__":
    run(verbose=True)