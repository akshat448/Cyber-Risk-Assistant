"""
data_loader.py
--------------
Central data loading and joining utility.
Every baseline and the Phase 1 system imports from here.
This ensures all experiments run on identical, consistently-cleaned data.
"""

import pandas as pd
import re
from pathlib import Path

DATA_DIR = Path(__file__).parent.parent / "data"


# ---------------------------------------------------------------------------
# Individual loaders
# ---------------------------------------------------------------------------

def load_assets() -> pd.DataFrame:
    df = pd.read_csv(DATA_DIR / "assets.csv")
    # Normalise boolean-like columns
    df["internet_exposed"] = df["internet_exposed"].str.strip().str.lower().map(
        {"yes": True, "no": False}
    )
    df["edr_installed"] = df["edr_installed"].str.strip().str.lower().map(
        {"yes": True, "no": False}
    )
    # Flag stale assets (not seen in 30+ days)
    df["is_stale"] = df["last_seen_days"] > 30
    # Flag missing owner
    df["owner_missing"] = df["owner_team"].isna() | (df["owner_team"].str.strip() == "")
    return df


def load_vulnerabilities() -> pd.DataFrame:
    df = pd.read_csv(DATA_DIR / "vulnerabilities.csv")
    df["exploit_available"] = df["exploit_available"].str.strip().str.lower().map(
        {"yes": True, "no": False}
    )
    df["patch_available"] = df["patch_available"].str.strip().str.lower().map(
        {"yes": True, "no": False}
    )
    df["is_internet_exposed"] = df["asset_exposure"].str.strip().str.lower() == "internet"
    df["auth_required"] = df["auth_required"].str.strip().str.lower().map(
        {"yes": True, "no": False}
    )
    # Only consider open vulnerabilities
    df = df[df["status"].str.strip().str.lower() == "open"].copy()
    return df


def load_threat_intel() -> pd.DataFrame:
    df = pd.read_csv(DATA_DIR / "threat_intelligence.csv")
    df["ransomware_association"] = df["ransomware_association"].str.strip().str.lower().map(
        {"yes": True, "no": False}
    )
    # Normalise active_last_seen to datetime
    df["active_last_seen"] = pd.to_datetime(df["active_last_seen"], errors="coerce")
    return df


def load_business_services() -> pd.DataFrame:
    df = pd.read_csv(DATA_DIR / "business_services.csv")
    df["customer_facing"] = df["customer_facing"].str.strip().str.lower().map(
        {"yes": True, "no": False}
    )
    return df


def load_remediation_hints() -> pd.DataFrame:
    return pd.read_csv(DATA_DIR / "remediation_guidance.csv")


def load_threat_report() -> str:
    return (DATA_DIR / "synthetic_threat_report.md").read_text()


# ---------------------------------------------------------------------------
# Ordinal encoders (shared across all scoring systems)
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
CRITICALITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
REVENUE_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
EXPLOIT_MATURITY_ORDER = {
    "Weaponized": 5,
    "Active Exploitation": 4,
    "Commodity Exploit": 3,
    "Proof of Concept": 2,
    "Social Engineering": 1,
    "Not Applicable": 0,
}
RISK_APPETITE_ORDER = {
    "Very Low": 4,   # Very Low appetite = amplify risk more
    "Low": 3,
    "Medium": 2,
    "High": 1,
    "Very High": 0,
}


# ---------------------------------------------------------------------------
# Master join — the single source of truth for all baselines
# ---------------------------------------------------------------------------

def build_master_df() -> pd.DataFrame:
    """
    Returns one row per (vulnerability, asset) pair with all context columns
    joined in. This is the canonical input to every scoring function.

    Join logic:
      vulns ← assets         (on asset_id)
      vulns ← business_svcs  (on business_service)
      vulns ← threat_intel   (on CVE; LEFT JOIN so unmatched vulns kept)

    For threat intel, a single CVE can match multiple campaigns.
    We keep ALL matches and aggregate to worst-case (highest maturity, any ransomware).
    """
    assets = load_assets()
    vulns  = load_vulnerabilities()
    bs     = load_business_services()
    ti     = load_threat_intel()

    # --- vuln + asset ---
    df = vulns.merge(assets, on="asset_id", how="left", suffixes=("_vuln", "_asset"))

    # Resolve exposure: prefer asset-level internet_exposed flag
    # (asset column is bool, vuln column is string "Internet"/"Internal")
    df["exposed"] = df["internet_exposed"].fillna(df["is_internet_exposed"])

    # --- + business service ---
    df = df.merge(
        bs[["business_service", "revenue_impact", "compliance_scope",
            "customer_facing", "rto_hours", "risk_appetite"]],
        on="business_service",
        how="left",
    )

    # --- + threat intel (aggregate per CVE) ---
    ti_agg = (
        ti.groupby("matched_cve_or_control")
        .agg(
            ti_match=("intel_id", "count"),
            ransomware_any=("ransomware_association", "any"),
            max_exploit_maturity=("exploit_maturity", lambda x: x.map(
                EXPLOIT_MATURITY_ORDER).max()),
            threat_actors=("threat_actor", lambda x: ", ".join(x.unique())),
            campaigns=("campaign_name", lambda x: ", ".join(x.unique())),
            ti_confidence=("confidence", lambda x: (
                "High" if "High" in x.values else
                "Medium" if "Medium" in x.values else "Low"
            )),
            ti_summary=("summary", "first"),
        )
        .reset_index()
        .rename(columns={"matched_cve_or_control": "cve"})
    )

    df = df.merge(ti_agg, on="cve", how="left")

    # Fill NaN for unmatched TI rows
    df["ti_match"]             = df["ti_match"].fillna(0).astype(int)
    df["ransomware_any"]       = df["ransomware_any"].fillna(False)
    df["max_exploit_maturity"] = df["max_exploit_maturity"].fillna(0)
    df["threat_actors"]        = df["threat_actors"].fillna("None")
    df["campaigns"]            = df["campaigns"].fillna("None")
    df["ti_confidence"]        = df["ti_confidence"].fillna("None")
    df["ti_summary"]           = df["ti_summary"].fillna("")

    # Ordinal encode for scoring
    df["severity_score"]    = df["severity"].map(SEVERITY_ORDER).fillna(0)
    df["criticality_score"] = df["criticality"].map(CRITICALITY_ORDER).fillna(0)
    df["revenue_score"]     = df["revenue_impact"].map(REVENUE_ORDER).fillna(0)
    df["risk_appetite_amp"] = df["risk_appetite"].map(RISK_APPETITE_ORDER).fillna(2)

    # Synthetic CVE flag
    df["is_synthetic_cve"] = df["cve"].str.startswith("CVE-SYN") | \
                              ~df["cve"].str.match(r"^CVE-\d{4}-\d+$")

    return df


# ---------------------------------------------------------------------------
# Deduplication helper — used AFTER scoring to pick top-5 diverse risks
# ---------------------------------------------------------------------------

def deduplicate_top5(
    df: pd.DataFrame,
    score_col: str = "risk_score",
    top_n: int = 5
) -> pd.DataFrame:
    """
    Deduplicates at (cve, campaign) level.

    Keeps the highest-scoring asset row as the representative,
    but aggregates all affected assets into grouped fields.

    Goals:
      - avoid duplicate CVEs occupying multiple top slots
      - surface campaign-level risk scenarios
      - improve executive readability
      - preserve exploit-chain visibility for Remote Access services
    """
    df = df.sort_values(score_col, ascending=False).copy()
    seen_cve_campaign = set()
    service_count = {}
    selected = []
    # ── Pre-aggregate affected assets per (cve, campaign) ──────────────
    cve_camp_assets = (
        df.groupby(["cve", "campaigns"])["asset_name"]
        .apply(lambda x: ", ".join(x.dropna().astype(str).unique()))
        .to_dict()
    )
    cve_camp_ids = (
        df.groupby(["cve", "campaigns"])["asset_id"]
        .apply(lambda x: ", ".join(x.dropna().astype(str).unique()))
        .to_dict()
    )
    # ── Selection loop ─────────────────────────────────────────────────
    for _, row in df.iterrows():
        key = (
            row["cve"],
            row.get("campaigns", "None")
        )
        svc = row.get("business_service", "unknown")
        # Skip duplicate CVE+campaign pairs
        if key in seen_cve_campaign:
            continue
        # Allow broader exploit-chain visibility for Remote Access
        svc_limit = 3 if svc == "Remote Access" else 2
        if service_count.get(svc, 0) >= svc_limit:
            continue
        # Attach grouped asset context
        row = row.copy()
        row["affected_assets"] = cve_camp_assets.get(
            key,
            row.get("asset_name", row.get("asset_id"))
        )
        row["affected_asset_ids"] = cve_camp_ids.get(
            key,
            row.get("asset_id", "")
        )
        selected.append(row)
        seen_cve_campaign.add(key)
        service_count[svc] = service_count.get(svc, 0) + 1
        if len(selected) == top_n:
            break
    return pd.DataFrame(selected)


# ---------------------------------------------------------------------------
# Report formatter — shared pretty-printer for all baselines
# ---------------------------------------------------------------------------
def format_risk_entry(
    rank: int,
    row: pd.Series,
    score_col: str = "risk_score",
    label: str = ""
) -> str:

    assets_str = row.get(
        "affected_assets",
        row.get("asset_name", row.get("asset_id"))
    )

    ids_str = row.get(
        "affected_asset_ids",
        row.get("asset_id")
    )

    asset_line = f"Asset(s)    : {assets_str} [{ids_str}]"

    lines = [
        f"{'='*60}",
        f"RISK #{rank}  [{label}]  Score: {row[score_col]:.2f}",
        f"{'='*60}",
        asset_line,
        f"Vuln        : {row['vulnerability_name']} ({row['cve']})",
        f"CVSS        : {row['cvss']}  |  Severity: {row['severity']}",
        f"Exposed     : {'YES - Internet Facing' if row.get('exposed') else 'Internal only'}",
        f"Exploit     : {'Available' if row.get('exploit_available') else 'Not available'}",
        f"EDR         : {'Missing' if not row.get('edr_installed') else 'Installed'}",
        f"Business Svc: {row.get('business_service', 'Unknown')}",
        f"Revenue Imp : {row.get('revenue_impact', 'Unknown')}",
        f"Compliance  : {row.get('compliance_scope', 'None')}",
        f"Threat Actor: {row.get('threat_actors', 'None')}",
        f"Campaign    : {row.get('campaigns', 'None')}",
        f"Ransomware  : {'YES' if row.get('ransomware_any') else 'No'}",
        f"TI Matches  : {row.get('ti_match', 0)}",
        f"Synthetic CVE: {'Yes' if row.get('is_synthetic_cve') else 'No (Real CVE)'}",
    ]

    return "\n".join(lines)