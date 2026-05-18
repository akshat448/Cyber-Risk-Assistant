"""
threat_report_parser.py
-----------------------
Parses synthetic_threat_report.md into structured signals + RAG chunks.

Two roles:
  1. STRUCTURED extraction (used in scorer_phase1.py)
     → dict {cve: {actor, ransomware, region}} for O(1) lookup
  2. RAW CHUNKS (used in nist_rag.py)
     → one chunk per campaign section for embedding

Extraction uses regex over the deterministic Markdown structure.
No LLM needed here — the format is consistent and parseable.
The LLM is reserved for the synthesis step (explaining, not extracting).
"""

import re, logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

REPORT_PATH = Path(__file__).parent.parent / "data" / "synthetic_threat_report.md"

CVE_PATTERN = re.compile(
    r"(CVE-(?:SYN-)?\d{4}-[\d]+|CICD-SYN-\d+|CLOUD-SYN-\d+|K8S-SYN-\d+|CTRL-SYN-\d+)",
    re.IGNORECASE,
)


def parse_threat_report(path: Path = REPORT_PATH) -> dict:
    """
    Returns:
      campaigns  : list of campaign dicts
      cve_index  : {cve_id: {actor, campaign_name, ransomware, confidence, region}}
      raw_text   : full markdown for embedding
    """
    text = path.read_text(encoding="utf-8")
    campaigns = _extract_campaigns(text)
    cve_index = {}
    for c in campaigns:
        for cve in c["cves"]:
            if cve not in cve_index:
                cve_index[cve] = {
                    "actor":         c["actor"],
                    "campaign_name": c["campaign_name"],
                    "ransomware":    c["ransomware"],
                    "confidence":    c["confidence"],
                    "region":        c["region"],
                }
            else:
                # CVE appears in multiple campaigns — append both actors
                cve_index[cve]["actor"] += f" + {c['actor']}"

    logger.info(f"Threat report: {len(campaigns)} campaigns, {len(cve_index)} CVEs indexed")
    return {"campaigns": campaigns, "cve_index": cve_index, "raw_text": text}


def _extract_campaigns(text: str) -> list[dict]:
    sections = re.split(r"\n###\s+\d+\.\s+", text)
    campaigns = []
    for sec in sections[1:]:
        lines = sec.strip().splitlines()
        header = lines[0] if lines else ""
        # "CrimsonJackal — "Gateway Breaker""
        actor_m  = re.match(r"([A-Za-z]+)\s*[—–]", header)
        actor    = actor_m.group(1) if actor_m else "Unknown"
        camp_m   = re.search(r'[""""](.+?)[""""]', header)
        camp_name= camp_m.group(1) if camp_m else header.strip()

        exploit_line = _field(sec, "Exploit chain")
        target_line  = _field(sec, "Target profile")
        rw_line      = _field(sec, "Ransomware")
        conf_line    = _field(sec, "Confidence")

        cves = CVE_PATTERN.findall(exploit_line or sec)
        ransomware = False
        if rw_line:
            ransomware = not rw_line.strip().lower().startswith("no")

        region = "Global"
        for kw, label in [("uae","Middle East/GCC"),("gulf","Middle East/GCC"),
                           ("middle east","Middle East/GCC"),("gcc","Middle East/GCC"),
                           ("mena","MENA"),("saudi","Middle East/GCC")]:
            if kw in (target_line or sec).lower():
                region = label; break

        campaigns.append({
            "actor":         actor,
            "campaign_name": camp_name,
            "cves":          list(dict.fromkeys(cves)),
            "ransomware":    ransomware,
            "confidence":    (conf_line or "Unknown").strip().rstrip("."),
            "region":        region,
            "target":        target_line or "",
            "raw_text":      sec,
        })
    return campaigns


def _field(text: str, label: str) -> Optional[str]:
    m = re.search(rf"\*\*{re.escape(label)}[:\*\s]*\*\*\s*(.+?)(?:\n|$)", text, re.IGNORECASE)
    return m.group(1).strip() if m else None


def get_report_chunks(path: Path = REPORT_PATH) -> list[dict]:
    """
    Returns chunks for ChromaDB embedding.
    One chunk per campaign — keeps actor + CVE + TTPs + IOCs together
    so a query for "Fortinet VPN" retrieves the whole CrimsonJackal section.

    Chunking rationale documented here for README Q1:
    Splitting by paragraph would separate the CVE list from the IOC context,
    degrading retrieval quality. One campaign = one semantic unit.
    """
    result = parse_threat_report(path)
    chunks = []

    # Executive overview as a standalone chunk
    raw = result["raw_text"]
    ov = re.search(r"## Executive Overview\n+(.*?)\n\n---", raw, re.DOTALL)
    if ov:
        chunks.append({
            "id":   "threat_overview",
            "text": ov.group(1).strip(),
            "meta": {"source": "threat_report", "type": "overview"},
        })

    for i, c in enumerate(result["campaigns"]):
        chunks.append({
            "id":   f"threat_campaign_{i+1}_{c['actor']}",
            "text": c["raw_text"],
            "meta": {
                "source":     "threat_report",
                "actor":      c["actor"],
                "campaign":   c["campaign_name"],
                "cves":       ", ".join(c["cves"]),
                "ransomware": str(c["ransomware"]),
                "region":     c["region"],
            },
        })

    return chunks


if __name__ == "__main__":
    result = parse_threat_report()
    print(f"Campaigns: {len(result['campaigns'])}")
    for c in result["campaigns"]:
        print(f"  {c['actor']:18s} | ransomware={str(c['ransomware']):5s} | CVEs={c['cves']}")
    print(f"\nCVE index ({len(result['cve_index'])} entries):")
    for cve, info in list(result["cve_index"].items())[:8]:
        print(f"  {cve:30s} → {info['actor']} | rw={info['ransomware']}")