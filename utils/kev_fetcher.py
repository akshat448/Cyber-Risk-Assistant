"""
kev_fetcher.py
--------------
Fetches CISA Known Exploited Vulnerabilities (KEV) catalog.

Degradation chain:
  1. Cache < 24h old → use it (fast, offline-safe)
  2. Download from GitHub (cisagov/kev-data) → save cache
  3. Stale cache → use with warning
  4. Hardcoded fallback subset → never crashes the pipeline

The source used is returned alongside data so it appears in the report.
This is one of the three failure modes documented in the README:
  "If the CISA GitHub is unreachable during evaluation, the pipeline
   falls back to a hardcoded subset of KEV CVEs. Coverage is partial;
   the fallback set is pre-validated against the dataset's real CVEs."
"""

import json, time, logging, requests, pandas as pd
from pathlib import Path

logger = logging.getLogger(__name__)

KEV_URL            = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CACHE_FILE         = Path(__file__).parent.parent / "data" / ".kev_cache.json"
CACHE_MAX_AGE_HRS  = 24

# Fallback: manually validated against CISA KEV (May 2026)
# Only used when network AND cache are both unavailable
KEV_FALLBACK = {
    "CVE-2024-21762": "Known",   # Fortinet SSL-VPN — CrimsonJackal
    "CVE-2024-55591": "Known",   # Fortinet auth bypass — CrimsonJackal
    "CVE-2023-4966":  "Known",   # Citrix NetScaler — IronVeil
    "CVE-2024-27198": "Unknown", # JetBrains TeamCity — SilentForge
    "CVE-2024-23897": "Known",   # Jenkins file read — SilentForge
    "CVE-2023-22527": "Known",   # Confluence OGNL — RedMantis
    "CVE-2023-22515": "Known",   # Confluence access — RedMantis
    "CVE-2023-22518": "Known",   # Confluence auth — RedMantis
    "CVE-2024-6387":  "Unknown", # regreSSHion OpenSSH
    "CVE-2024-21410": "Unknown", # Exchange NTLM relay
    "CVE-2024-28986": "Known",   # SolarWinds
    "CVE-2024-28987": "Unknown", # SolarWinds
    "CVE-2024-4577":  "Known",   # PHP CGI — active exploitation
    "CVE-2024-10978": "Unknown", # PostgreSQL
}


def load_kev() -> tuple[pd.DataFrame, str]:
    """
    Returns (df, source_label).
    df has at minimum: cveID, knownRansomwareCampaignUse
    source_label is one of: 'live', 'cache', 'stale_cache (Xh)', 'fallback'
    """
    # 1. Fresh cache
    if CACHE_FILE.exists():
        age_h = (time.time() - CACHE_FILE.stat().st_mtime) / 3600
        if age_h < CACHE_MAX_AGE_HRS:
            logger.info(f"KEV: cache hit ({age_h:.1f}h old)")
            return _parse_cache(), "cache"

    # 2. Live download
    try:
        logger.info("KEV: downloading from CISA GitHub…")
        r = requests.get(KEV_URL, timeout=15)
        r.raise_for_status()
        data = r.json()
        CACHE_FILE.write_text(json.dumps(data))
        df = pd.DataFrame(data["vulnerabilities"])
        logger.info(f"KEV: {len(df)} entries downloaded and cached")
        return df, "live"
    except Exception as e:
        logger.warning(f"KEV: download failed ({e})")

    # 3. Stale cache
    if CACHE_FILE.exists():
        age_h = (time.time() - CACHE_FILE.stat().st_mtime) / 3600
        logger.warning(f"KEV: using stale cache ({age_h:.0f}h old)")
        return _parse_cache(), f"stale_cache ({age_h:.0f}h old)"

    # 4. Hardcoded fallback
    logger.error("KEV: all sources unavailable — using hardcoded fallback")
    rows = [{"cveID": cve, "knownRansomwareCampaignUse": rw}
            for cve, rw in KEV_FALLBACK.items()]
    return pd.DataFrame(rows), "fallback"


def _parse_cache() -> pd.DataFrame:
    data = json.loads(CACHE_FILE.read_text())
    return pd.DataFrame(data["vulnerabilities"])


def enrich_with_kev(df: pd.DataFrame) -> tuple[pd.DataFrame, str]:
    """
    Adds two columns:
      kev_match      (bool) — CVE is in KEV catalog
      kev_ransomware (bool) — KEV flags knownRansomwareCampaignUse == Known
    """
    kev, source = load_kev()
    kev_ids   = set(kev["cveID"].str.strip())
    kev_rw    = set(
        kev[kev["knownRansomwareCampaignUse"].str.lower() == "known"]["cveID"].str.strip()
    ) if "knownRansomwareCampaignUse" in kev.columns else set()

    df = df.copy()
    df["kev_match"]      = df["cve"].isin(kev_ids)
    df["kev_ransomware"] = df["cve"].isin(kev_rw)

    n_match = df["kev_match"].sum()
    n_rw    = df["kev_ransomware"].sum()
    logger.info(f"KEV enrichment [{source}]: {n_match} matched, {n_rw} ransomware-flagged")
    return df, source