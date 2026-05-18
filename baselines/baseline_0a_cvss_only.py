"""
baseline_0a_cvss_only.py
------------------------
BASELINE 0A — CVSS Score Only

The simplest possible ranker: sort vulnerabilities by CVSS score descending.
No context, no threat intel, no business impact.
This is what most organisations actually do today.

Purpose in the evaluation:
  - Establishes the floor: any smarter system should beat this
  - Demonstrates concretely why CVSS-only is insufficient
  - Produces a comparison list: "look at what rank #1 was here vs Phase 1"

Expected failure mode:
  A CVSS 9.8 on a stale internal dev server with no threat actor match
  will rank above a CVSS 8.1 on an internet-exposed payment gateway
  targeted by an active ransomware campaign. This is backwards.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
from utils.data_loader import build_master_df, format_risk_entry, deduplicate_top5


def score_cvss_only(df: pd.DataFrame) -> pd.DataFrame:
    """Scoring: CVSS base score. Nothing else."""
    df = df.copy()
    df["risk_score"] = df["cvss"]
    return df


def run(verbose: bool = True) -> pd.DataFrame:
    master = build_master_df()
    scored = score_cvss_only(master)
    top5   = deduplicate_top5(scored, score_col="risk_score")

    if verbose:
        print("\n" + "="*60)
        print("BASELINE 0A — CVSS ONLY")
        print("Ranking logic: sort by CVSS score descending. No context.")
        print("="*60 + "\n")

        for rank, (_, row) in enumerate(top5.iterrows(), start=1):
            print(format_risk_entry(rank, row, score_col="risk_score", label="CVSS-Only"))
            # Show what context signals this baseline is IGNORING
            ignored = []
            if row.get("exposed"):
                ignored.append("internet-exposed")
            if row.get("ransomware_any"):
                ignored.append("ransomware campaign active")
            if not row.get("edr_installed"):
                ignored.append("no EDR on asset")
            if row.get("ti_match", 0) > 0:
                ignored.append(f"matched by threat actor ({row['threat_actors']})")
            if row.get("revenue_score", 0) >= 3:
                ignored.append(f"Critical/High revenue impact service")
            if ignored:
                print(f"⚠ Signals IGNORED by this baseline: {', '.join(ignored)}")
            print()

        # Summary table
        print("\n--- SUMMARY TABLE (CVSS Only) ---")
        summary = top5[["asset_name", "cve", "cvss", "severity", "exposed",
                          "ransomware_any", "ti_match", "business_service",
                          "revenue_impact", "risk_score"]].copy()
        summary["exposed"]        = summary["exposed"].map({True: "YES", False: "No"})
        summary["ransomware_any"] = summary["ransomware_any"].map({True: "YES", False: "No"})
        print(summary.to_string(index=False))

        print("\n[Baseline 0A complete — run baseline_0b and baseline_0c for comparison]")

    return top5


if __name__ == "__main__":
    run(verbose=True)