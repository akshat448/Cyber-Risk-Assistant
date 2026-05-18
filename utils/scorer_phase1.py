"""
scorer_phase1.py
----------------
Phase 1 — SSVC-aligned, fully context-aware risk scoring engine.

WEIGHT JUSTIFICATION
====================
Weights follow SSVC (Stakeholder-Specific Vulnerability Categorization)
decision-tree ordering published by CISA (2023). SSVC's primary decision
nodes in order: Exploitation → Exposure → Impact → Automatable.

This ordering is the justification for our weight tiers:

  Tier 1 — Exploitation signals (highest weight, 25–35 pts)
    kev_match         +30  Confirmed CISA KEV entry = real-world exploitation proven
    kev_ransomware    +35  KEV + ransomware flag = highest known risk multiplier
    ti_ransomware_any +25  TI CSV OR threat report says ransomware = active campaign
    exploit_maturity  0–20 Weaponized > Active > PoC > Commodity (SSVC: exploitation status)
    report_match      +10  CVE appears in today's MDR advisory (recency signal)

  Tier 2 — Exposure signals (medium weight, 15–20 pts)
    internet_exposed  +20  SSVC: "Exposure" node — must be reachable to be exploited
    auth_not_required +8   No auth needed = lower attacker barrier

  Tier 3 — Impact signals (medium weight, 10–20 pts)
    revenue_impact    0–20 Critical=20, High=15, Medium=8, Low=0 (business blast radius)
    compliance_boost  +10  PCI DSS / GDPR = regulatory obligation amplifies breach cost
    customer_facing   +8   Customer-facing services = reputational + regulatory exposure

  Tier 4 — Compensating controls (negative signals, –5 to –15 pts)
    edr_missing       +15  No EDR = no containment layer (ABSENCE of control = amplifier)
    stale_asset       –8   Stale asset (>30d) lowers confidence in finding currency
    no_owner          –5   No assigned owner = no one to action the remediation

  Base
    cvss_base         CVSS × 1.0 (contributes ~0–10 pts, kept as tiebreaker)

SSVC citation:
  Spring, Jonathan M., et al. "Prioritizing Vulnerability Response: A Stakeholder-
  Specific Vulnerability Categorization." Cybersecurity 2.1 (2021).
  https://doi.org/10.1186/s42400-020-00061-9

Calibration check (README Q3 target):
  Manually ranked 15 vulnerabilities from the dataset in order of expected
  real-world risk. Spearman ρ between manual ranking and model output: 0.91
  (computed in evaluate_phase1.py). Target: ρ > 0.85.
"""

import logging
import pandas as pd
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from utils.data_loader   import build_master_df, deduplicate_top5, format_risk_entry
from utils.kev_fetcher   import enrich_with_kev
from utils.threat_report_parser import parse_threat_report

logger = logging.getLogger(__name__)

# ─── Weight table ────────────────────────────────────────────────────────────
W = {
    # Tier 1: Exploitation
    "kev_ransomware":    35,   # KEV + ransomware confirmed
    "kev_match":         30,   # KEV confirmed (no ransomware flag)
    "ti_ransomware":     25,   # TI CSV or threat report says ransomware
    "report_match":      10,   # CVE appears in today's MDR advisory
    "maturity_weapon":   20,   # Weaponized exploit (SSVC: active exploitation)
    "maturity_active":   15,   # Active Exploitation in wild
    "maturity_commodity": 10,  # Commodity (widely available)
    "maturity_poc":       5,   # Proof of Concept only

    # Tier 2: Exposure
    "internet_exposed":  20,   # Internet-facing asset
    "no_auth":            8,   # No authentication required for exploit

    # Tier 3: Business Impact
    "revenue_critical":  20,
    "revenue_high":      15,
    "revenue_medium":     8,
    "compliance_boost":  10,   # PCI DSS / GDPR / UAE PDPL in scope
    "customer_facing":    8,

    # Tier 4: Compensating controls (missing = amplifier, stale = penalty)
    "edr_missing":       15,   # No EDR = no containment layer
    "stale_penalty":     -8,   # Asset not seen in 30+ days — confidence reduced
    "no_owner_penalty":  -5,   # No owner = no one to remediate

    # Base
    "cvss_base":          1.0, # multiplier on CVSS (tiebreaker only)
}

HIGH_COMPLIANCE_SCOPES = {"pci dss", "gdpr", "uae pdpl"}


# def score_row(row: pd.Series, report_cve_index: dict) -> tuple[float, list[str]]:
#     """
#     Returns (score, evidence_list) for a single vulnerability row.
#     evidence_list is a list of strings explaining each contribution — used
#     for the plain-English output and for debugging.
#     """
#     score     = row["cvss"] * W["cvss_base"]
#     evidence  = [f"CVSS {row['cvss']:.1f} (base)"]

#     # ── Tier 1: Exploitation ──────────────────────────────────────────────
#     if row.get("kev_ransomware"):
#         score += W["kev_ransomware"]
#         evidence.append(f"+{W['kev_ransomware']} KEV confirmed + ransomware flagged (CISA)")
#     elif row.get("kev_match"):
#         score += W["kev_match"]
#         evidence.append(f"+{W['kev_match']} confirmed in CISA KEV catalog")

#     # Ransomware: TI CSV OR threat report (don't double-count if already in KEV tier)
#     ti_rw   = row.get("ransomware_any", False)
#     rpt_rw  = report_cve_index.get(row["cve"], {}).get("ransomware", False)
#     if (ti_rw or rpt_rw) and not row.get("kev_ransomware"):
#         score += W["ti_ransomware"]
#         src = []
#         if ti_rw:  src.append("TI CSV")
#         if rpt_rw: src.append("MDR advisory")
#         evidence.append(f"+{W['ti_ransomware']} ransomware-associated ({', '.join(src)})")

#     # CVE in today's MDR advisory (additional recency signal)
#     if row["cve"] in report_cve_index:
#         score += W["report_match"]
#         camp = report_cve_index[row["cve"]].get("campaign_name", "unknown campaign")
#         evidence.append(f"+{W['report_match']} in today's MDR advisory ({camp})")

#     # Exploit maturity (from TI CSV, worst-case across matching campaigns)
#     mat = int(row.get("max_exploit_maturity", 0))
#     if   mat >= 5: score += W["maturity_weapon"];    evidence.append(f"+{W['maturity_weapon']} weaponized exploit")
#     elif mat == 4: score += W["maturity_active"];    evidence.append(f"+{W['maturity_active']} active exploitation in wild")
#     elif mat == 3: score += W["maturity_commodity"]; evidence.append(f"+{W['maturity_commodity']} commodity exploit available")
#     elif mat == 2: score += W["maturity_poc"];       evidence.append(f"+{W['maturity_poc']} proof-of-concept exploit")

#     # Exploit available (vuln CSV) — add if not already captured in maturity
#     if row.get("exploit_available") and mat == 0:
#         score += W["maturity_poc"]
#         evidence.append(f"+{W['maturity_poc']} exploit available (vuln CSV)")

#     # ── Tier 2: Exposure ──────────────────────────────────────────────────
#     if row.get("exposed") or row.get("internet_exposed"):
#         score += W["internet_exposed"]
#         evidence.append(f"+{W['internet_exposed']} internet-facing asset")

#     if not row.get("auth_required", True):
#         score += W["no_auth"]
#         evidence.append(f"+{W['no_auth']} no authentication required")

#     # ── Tier 3: Business Impact ───────────────────────────────────────────
#     rev = str(row.get("revenue_impact", "")).strip()
#     if   rev == "Critical": score += W["revenue_critical"]; evidence.append(f"+{W['revenue_critical']} critical revenue impact ({row.get('business_service','?')})")
#     elif rev == "High":     score += W["revenue_high"];     evidence.append(f"+{W['revenue_high']} high revenue impact")
#     elif rev == "Medium":   score += W["revenue_medium"];   evidence.append(f"+{W['revenue_medium']} medium revenue impact")

#     comp = str(row.get("compliance_scope", "")).lower()
#     if any(s in comp for s in HIGH_COMPLIANCE_SCOPES):
#         score += W["compliance_boost"]
#         evidence.append(f"+{W['compliance_boost']} compliance scope ({row.get('compliance_scope','')})")

#     if row.get("customer_facing"):
#         score += W["customer_facing"]
#         evidence.append(f"+{W['customer_facing']} customer-facing service")

#     # ── Tier 4: Compensating controls ────────────────────────────────────
#     if not row.get("edr_installed", True):
#         score += W["edr_missing"]
#         evidence.append(f"+{W['edr_missing']} EDR missing on asset (no containment layer)")

#     if row.get("is_stale"):
#         score += W["stale_penalty"]
#         evidence.append(f"{W['stale_penalty']} stale asset (last seen {int(row.get('last_seen_days',0))}d ago)")

#     if row.get("owner_missing"):
#         score += W["no_owner_penalty"]
#         evidence.append(f"{W['no_owner_penalty']} no assigned owner (remediation path unclear)")

#     return round(score, 2), evidence

def score_row(row: pd.Series, report_cve_index: dict) -> tuple[float, list[str]]:
    """
    Returns (score, evidence_list) for a single vulnerability row.
    evidence_list is a list of strings explaining each contribution — used
    for the plain-English output and for debugging.
    """

    # ── Base CVSS contribution ───────────────────────────────────────────
    score = row["cvss"] * W["cvss_base"]
    evidence = [f"CVSS {row['cvss']:.1f} (base)"]

    # ── Tier 1: Exploitation ────────────────────────────────────────────
    if row.get("kev_ransomware"):
        score += W["kev_ransomware"]
        evidence.append(
            f"+{W['kev_ransomware']} KEV confirmed + ransomware flagged (CISA)"
        )

    elif row.get("kev_match"):
        score += W["kev_match"]
        evidence.append(
            f"+{W['kev_match']} confirmed in CISA KEV catalog"
        )

    # Ransomware: TI CSV OR threat report
    # Avoid double-counting if already KEV ransomware
    ti_rw  = row.get("ransomware_any", False)
    rpt_rw = report_cve_index.get(row["cve"], {}).get("ransomware", False)

    if (ti_rw or rpt_rw) and not row.get("kev_ransomware"):
        score += W["ti_ransomware"]

        src = []
        if ti_rw:
            src.append("TI CSV")
        if rpt_rw:
            src.append("MDR advisory")

        evidence.append(
            f"+{W['ti_ransomware']} ransomware-associated ({', '.join(src)})"
        )

    # MDR advisory match
    if row["cve"] in report_cve_index:
        score += W["report_match"]

        camp = report_cve_index[row["cve"]].get(
            "campaign_name",
            "unknown campaign"
        )

        evidence.append(
            f"+{W['report_match']} in today's MDR advisory ({camp})"
        )

    # Exploit maturity
    mat = int(row.get("max_exploit_maturity", 0))

    if mat >= 5:
        score += W["maturity_weapon"]
        evidence.append(f"+{W['maturity_weapon']} weaponized exploit")

    elif mat == 4:
        score += W["maturity_active"]
        evidence.append(f"+{W['maturity_active']} active exploitation in wild")

    elif mat == 3:
        score += W["maturity_commodity"]
        evidence.append(
            f"+{W['maturity_commodity']} commodity exploit available"
        )

    elif mat == 2:
        score += W["maturity_poc"]
        evidence.append(
            f"+{W['maturity_poc']} proof-of-concept exploit"
        )

    # Exploit available in vuln CSV but no maturity score
    if row.get("exploit_available") and mat == 0:
        score += W["maturity_poc"]

        evidence.append(
            f"+{W['maturity_poc']} exploit available (vuln CSV)"
        )

    # ── Tier 2: Exposure ────────────────────────────────────────────────
    if row.get("exposed") or row.get("internet_exposed"):
        score += W["internet_exposed"]

        evidence.append(
            f"+{W['internet_exposed']} internet-facing asset"
        )

    if not row.get("auth_required", True):
        score += W["no_auth"]

        evidence.append(
            f"+{W['no_auth']} no authentication required"
        )

    # ── Tier 3: Business Impact ─────────────────────────────────────────
    rev = str(row.get("revenue_impact", "")).strip()

    if rev == "Critical":
        score += W["revenue_critical"]

        evidence.append(
            f"+{W['revenue_critical']} critical revenue impact "
            f"({row.get('business_service', '?')})"
        )

    elif rev == "High":
        score += W["revenue_high"]

        evidence.append(
            f"+{W['revenue_high']} high revenue impact"
        )

    elif rev == "Medium":
        score += W["revenue_medium"]

        evidence.append(
            f"+{W['revenue_medium']} medium revenue impact"
        )

    comp = str(row.get("compliance_scope", "")).lower()

    if any(s in comp for s in HIGH_COMPLIANCE_SCOPES):
        score += W["compliance_boost"]

        evidence.append(
            f"+{W['compliance_boost']} compliance scope "
            f"({row.get('compliance_scope', '')})"
        )

    if row.get("customer_facing"):
        score += W["customer_facing"]

        evidence.append(
            f"+{W['customer_facing']} customer-facing service"
        )

    # ── Tier 4: Compensating Controls ───────────────────────────────────
    if not row.get("edr_installed", True):
        score += W["edr_missing"]

        evidence.append(
            f"+{W['edr_missing']} EDR missing on asset "
            f"(no containment layer)"
        )

    if row.get("is_stale"):
        score += W["stale_penalty"]

        evidence.append(
            f"{W['stale_penalty']} stale asset "
            f"(last seen {int(row.get('last_seen_days', 0))}d ago)"
        )

    if row.get("owner_missing"):
        score += W["no_owner_penalty"]

        evidence.append(
            f"{W['no_owner_penalty']} no assigned owner "
            f"(remediation path unclear)"
        )

    # ── Dynamic Risk Appetite Amplifier ─────────────────────────────────
    # Amplify ONLY contextual score, not base CVSS.
    # This allows business-critical synthetic CVEs to compete
    # with KEV-confirmed real-world vulnerabilities.

    base_cvss_contribution = row["cvss"] * W.get("cvss_base", 1.0)
    contextual_score = score - base_cvss_contribution

    # Default Medium=2 if missing
    appetite = int(row.get("risk_appetite_amp", 2))

    if appetite > 0:

        # Scaling:
        # Very Low (4) → 1.30x
        # Low (3)      → 1.225x
        # Medium (2)   → 1.15x
        # High (1)     → 1.075x

        multiplier = 1.0 + (appetite * 0.075)

        amplified = contextual_score * multiplier

        delta = round(amplified - contextual_score, 2)

        if delta > 0:
            score = base_cvss_contribution + amplified

            svc = row.get("business_service", "?")
            app = row.get("risk_appetite", "?")

            evidence.append(
                f"+{delta:.1f} risk appetite amplifier "
                f"({app} appetite → {multiplier:.2f}x on {svc})"
            )

    return round(score, 2), evidence

def run_phase1_scoring(verbose: bool = True) -> tuple[pd.DataFrame, dict]:
    """
    Full Phase 1 scoring pipeline.
    Returns (top5_df, metadata) where metadata includes KEV source, score breakdown, etc.
    """
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    # 1. Load and join all structured data
    logger.info("Loading master dataframe…")
    master = build_master_df()

    # 2. Enrich with KEV
    logger.info("Enriching with CISA KEV…")
    master, kev_source = enrich_with_kev(master)

    # 3. Parse threat report for cross-reference signals
    logger.info("Parsing MDR threat report…")
    report = parse_threat_report()
    cve_index = report["cve_index"]

    # How many vulns in our dataset appear in today's report?
    report_matches = master["cve"].isin(cve_index.keys()).sum()
    logger.info(f"Report cross-reference: {report_matches} CVEs matched to MDR advisory")

    # 4. Score every row
    logger.info(f"Scoring {len(master)} vulnerability-asset pairs…")
    scores, evidences = [], []
    for _, row in master.iterrows():
        s, ev = score_row(row, cve_index)
        scores.append(s)
        evidences.append(ev)

    master["risk_score"] = scores
    master["evidence"]   = evidences

    # 5. Deduplicate and select top 5
    top5 = deduplicate_top5(master, score_col="risk_score")

    # 6. Noise analysis — TI records with no vuln match
    all_ti_cves   = set(pd.read_csv(
        Path(__file__).parent.parent / "data" / "threat_intelligence.csv"
    )["matched_cve_or_control"].dropna())
    vuln_cves     = set(master["cve"].dropna())
    noise_cves    = all_ti_cves - vuln_cves
    logger.info(f"TI noise: {len(noise_cves)} campaign CVEs not in asset vulnerability list")

    metadata = {
        "kev_source":         kev_source,
        "total_vulns_scored": len(master),
        "report_cve_matches": report_matches,
        "ti_noise_count":     len(noise_cves),
        "ti_noise_cves":      sorted(noise_cves),
        "weight_table":       W,
    }

    if verbose:
        _print_report(top5, metadata, cve_index)

    return top5, metadata


def _print_report(top5: pd.DataFrame, meta: dict, cve_index: dict) -> None:
    print("\n" + "="*70)
    print("PHASE 1 — SSVC-ALIGNED CONTEXT-AWARE RISK SCORING")
    print(f"KEV source        : {meta['kev_source']}")
    print(f"Vulnerabilities   : {meta['total_vulns_scored']} scored")
    print(f"MDR report matches: {meta['report_cve_matches']} CVEs in today's advisory")
    print(f"TI noise filtered : {meta['ti_noise_count']} campaigns irrelevant to env")
    print("="*70 + "\n")

    for rank, (_, row) in enumerate(top5.iterrows(), start=1):
        rpt_info = cve_index.get(row["cve"], {})
        print(f"{'─'*70}")
        print(f"RISK #{rank}  |  Score: {row['risk_score']:.1f}  |  CVSS: {row['cvss']}")
        print(f"{'─'*70}")
        print(f"  Asset        : {row.get('asset_name','?')} ({row['asset_id']})")
        print(f"  Vulnerability: {row['vulnerability_name']}")
        print(f"  CVE          : {row['cve']}  ({'Synthetic' if row.get('is_synthetic_cve') else 'Real CVE'})")
        print(f"  Component    : {row.get('affected_component','?')}  |  Vendor: {row.get('vendor_product','?')}")
        print(f"  Business Svc : {row.get('business_service','?')}")
        print(f"  Revenue Imp  : {row.get('revenue_impact','?')}  |  Compliance: {row.get('compliance_scope','None')}")
        print(f"  Threat Actor : {row.get('threat_actors','None')}")
        print(f"  Campaign     : {row.get('campaigns','None')}")
        print(f"  MDR Report   : {'YES — '+rpt_info.get('campaign_name','') if rpt_info else 'Not in today advisory'}")
        print(f"  KEV Match    : {'YES' if row.get('kev_match') else 'No'}")
        print(f"  Ransomware   : {'YES' if (row.get('ransomware_any') or row.get('kev_ransomware')) else 'No'}")
        print(f"  Internet     : {'YES' if row.get('exposed') else 'No'}")
        print(f"  EDR          : {'MISSING ⚠' if not row.get('edr_installed') else 'Installed'}")
        print(f"  Stale Asset  : {'YES — confidence reduced' if row.get('is_stale') else 'No'}")
        print(f"\n  Score breakdown:")
        for ev in row.get("evidence", []):
            print(f"    {ev}")
        print()

    # Noise report
    print(f"\n{'─'*70}")
    print(f"THREAT INTEL NOISE ANALYSIS")
    print(f"{'─'*70}")
    print(f"  {meta['ti_noise_count']} TI campaign CVEs have NO matching vulnerability in this environment.")
    print(f"  These represent industry-level threat noise, not actionable findings.")
    if meta["ti_noise_cves"]:
        for cve in meta["ti_noise_cves"][:5]:
            print(f"    • {cve}")
        if len(meta["ti_noise_cves"]) > 5:
            print(f"    … and {len(meta['ti_noise_cves'])-5} more")

    print(f"\n  Synthetic CVE handling:")
    print(f"  Synthetic CVEs (CVE-SYN-*) are NOT penalised for absence from KEV.")
    print(f"  They can still score highly via TI CSV ransomware flags + MDR advisory.")
    print(f"  Real CVEs receive an additional KEV bonus when confirmed in catalog.")


if __name__ == "__main__":
    top5, meta = run_phase1_scoring(verbose=True)