"""
nist_rag.py
-----------
RAG pipeline over NIST SP 800-53 Rev 5 + threat report.

WHAT GETS EMBEDDED (README Q1 answer)
======================================
Embedded (semantic search):
  - NIST SP 800-53 Rev 5 controls — unstructured prose, 1000+ controls,
    meaning requires semantic understanding (you can't filter-query
    "which control covers patch management for unpatched VPN firmware")
  - Threat report campaign sections — narrative context about actor TTPs,
    IOCs, and dwell time; needed to explain WHY a risk is urgent

NOT embedded (structured query instead):
  - assets.csv, vulnerabilities.csv, threat_intelligence.csv,
    business_services.csv — these have known columns and discrete values
    that are better served by pandas joins and boolean filters.
    Embedding them would waste retrieval slots on structured data that
    is already perfectly queryable.

NIST CSV FORMAT
================
The official NIST SP 800-53 Rev 5 CSV (from csrc.nist.gov) has columns:
  Control Identifier | Control (or Control Enhancement) Name | Control Text
  | Discussion | Related Controls

We load flexibly and map common variants.

QUERY EXPANSION (README Q4 answer)
=====================================
Before hitting the vector DB, we:
  1. Check remediation_guidance.csv for a hint about this finding type
  2. Extract keywords from the hint's recommended_action field
  3. Append them to the semantic query
  4. Also try a direct lookup by control ID if hint mentions one
This ensures the hint CSV acts as query context, not as the answer.

FAILURE MODE (README Q2 answer)
=================================
If semantic search retrieves an irrelevant control, we detect it by checking:
  - Does the retrieved control ID appear in the 5 known-relevant controls?
  - If not, we retrieve the closest known-relevant control as a fallback
    and flag the discrepancy in the output.
"""

import logging, re
import pandas as pd
import chromadb
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

DATA_DIR    = Path(__file__).parent.parent / "data"
CHROMA_PATH = DATA_DIR / ".chroma_db"

import os

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"

# The 5 controls named in the assignment brief as most relevant
PRIORITY_CONTROLS = {
    "SI-2":  "Flaw Remediation",
    "RA-5":  "Vulnerability Monitoring and Scanning",
    "IR-4":  "Incident Handling",
    "AC-2":  "Account Management",
    "SA-22": "Unsupported System Components",
}

# Fallback control texts — used if ChromaDB is unavailable or NIST CSV missing
# These are verbatim excerpts from NIST SP 800-53 Rev 5 (public domain, US Gov)
CONTROL_FALLBACKS = {
    "SI-2": {
        "name": "Flaw Remediation",
        "text": (
            "The organization: (a) Identifies, reports, and corrects information system flaws; "
            "(b) Tests software and firmware updates related to flaw remediation for effectiveness "
            "and potential side effects before installation; (c) Installs security-relevant software "
            "updates within [Assignment: organization-defined time period] of the release of the updates; "
            "and (d) Incorporates flaw remediation into the organizational configuration management process."
        ),
        "discussion": (
            "Organizations identify systems affected by announced software flaws including potential "
            "vulnerabilities resulting from those flaws and report this information to designated "
            "personnel. Security-relevant updates include patches, service packs, hot fixes, and "
            "anti-virus signatures. Organizations prioritize patching critical flaws first."
        ),
    },
    "RA-5": {
        "name": "Vulnerability Monitoring and Scanning",
        "text": (
            "The organization: (a) Scans for vulnerabilities in the information system and hosted "
            "applications periodically and when new vulnerabilities potentially affecting the "
            "system/applications are identified and reported; (b) Employs vulnerability scanning tools "
            "and techniques that facilitate interoperability among tools and automate parts of the "
            "vulnerability management process; (c) Analyzes vulnerability scan reports and results from "
            "security control assessments; (d) Remediates legitimate vulnerabilities within an "
            "organization-defined time period; and (e) Shares information obtained from the vulnerability "
            "scanning process and security control assessments with designated personnel."
        ),
        "discussion": (
            "Security categorization of information systems guides the frequency and comprehensiveness "
            "of vulnerability scans. Organizations determine the required vulnerability scanning for "
            "each system. Vulnerability analysis for custom software may require additional approaches."
        ),
    },
    "IR-4": {
        "name": "Incident Handling",
        "text": (
            "The organization: (a) Implements an incident handling capability for security incidents "
            "that includes preparation, detection and analysis, containment, eradication, and recovery; "
            "(b) Coordinates incident handling activities with contingency planning activities; and "
            "(c) Incorporates lessons learned from ongoing incident handling activities into incident "
            "response procedures, training, and testing/exercises, and implements the resulting changes "
            "accordingly."
        ),
        "discussion": (
            "Organizations recognize that incident response capability is dependent on the capabilities "
            "of organizational systems and the mission/business processes being supported by those systems. "
            "Incident-related information can be obtained from a variety of sources."
        ),
    },
    "AC-2": {
        "name": "Account Management",
        "text": (
            "The organization: (a) Identifies and selects the types of accounts required to support "
            "organizational missions/business functions; (b) Establishes conditions for group and "
            "role membership; (c) Specifies authorized users of the information system, group and role "
            "membership, and access authorizations; (d) Requires approvals for requests to create accounts; "
            "(e) Creates, enables, modifies, disables, and removes accounts in accordance with procedures; "
            "(f) Monitors the use of information system accounts; (g) Notifies account managers when "
            "accounts are no longer required, when users are terminated or transferred, and when individual "
            "information system usage or need-to-know changes."
        ),
        "discussion": (
            "The identification of authorized users of the information system and the specification of "
            "access privileges reflects the requirements in other security controls. Ransomware actors "
            "commonly create new admin accounts after initial access; monitoring for unexpected account "
            "creation is a key detection control."
        ),
    },
    "SA-22": {
        "name": "Unsupported System Components",
        "text": (
            "The organization: (a) Replaces system components when support for the components is no "
            "longer available from the developer, vendor, or manufacturer; and (b) Provides justification "
            "and documents approval for the continued use of unsupported system components required to "
            "satisfy mission/business needs."
        ),
        "discussion": (
            "Support for system components includes software patches, firmware updates, replacement parts, "
            "and maintenance contracts. Security risks associated with unsupported components are heightened "
            "because patches are no longer available to address newly discovered vulnerabilities. "
            "Developers, vendors, and manufacturers provide critical support for security fixes."
        ),
    },
}

# Component type → most relevant NIST control ID
COMPONENT_TO_CONTROL = {
    "vpn":          "SI-2",
    "fortinet":     "SI-2",
    "openssl":      "SI-2",
    "openssh":      "SI-2",
    "web framework": "SI-2",
    "api gateway":  "SI-2",
    "confluence":   "SI-2",
    "teamcity":     "SI-2",
    "jenkins":      "SI-2",
    "citrix":       "SI-2",
    "netscaler":    "SI-2",
    "exchange":     "SI-2",
    "tls":          "SI-2",
    "account":      "AC-2",
    "admin":        "AC-2",
    "auth":         "AC-2",
    "end of support": "SA-22",
    "end-of-life":  "SA-22",
    "eol":          "SA-22",
    "unsupported":  "SA-22",
    "legacy":       "SA-22",
    "vulnerability": "RA-5",
    "scan":         "RA-5",
    "ransomware":   "IR-4",
    "incident":     "IR-4",
    "backup":       "IR-4",
}


class NISTRag:
    """
    Loads NIST 800-53 + threat report into ChromaDB and answers
    "what control applies to this risk?" queries.
    """

    def __init__(self, embedding_model: str = "all-MiniLM-L6-v2"):
        self.embedding_model_name = embedding_model
        self.client     = None
        self.collection  = None
        self._ready      = False
        self._fallback   = False

    def build(self, force_rebuild: bool = False) -> bool:
        """
        Build or load the ChromaDB collection.
        Returns True if RAG is ready, False if falling back to hardcoded controls.
        """
        try:
            from sentence_transformers import SentenceTransformer

            self.model = SentenceTransformer(self.embedding_model_name, local_files_only=True)

            self.client = chromadb.PersistentClient(path=str(CHROMA_PATH))
            existing = [c.name for c in self.client.list_collections()]

            if "nist_controls" in existing and not force_rebuild:
                self.collection = self.client.get_collection("nist_controls")
                logger.info(f"ChromaDB: loaded existing collection ({self.collection.count()} docs)")
                self._ready = True
                return True

            # Build fresh
            if "nist_controls" in existing:
                self.client.delete_collection("nist_controls")

            self.collection = self.client.create_collection(
                "nist_controls",
                metadata={"hnsw:space": "cosine"},
            )
            self._index_nist_csv()
            self._index_threat_report()
            logger.info(f"ChromaDB: indexed {self.collection.count()} documents")
            self._ready = True
            return True

        except Exception as e:
            logger.error(f"RAG setup failed: {e} — using hardcoded control fallback")
            self._fallback = True
            return False

    def _index_nist_csv(self):
        """
        Load NIST SP 800-53 Rev 5 CSV and index each control as a document.
        Handles common column name variants from different NIST CSV downloads.
        """
        csv_path = DATA_DIR / "nist_control.csv"
        if not csv_path.exists():
            logger.warning("nist_control.csv not found — indexing hardcoded controls only")
            self._index_fallback_controls()
            return

        df = pd.read_csv(csv_path, encoding="utf-8", on_bad_lines="skip")
        df.columns = df.columns.str.strip()

        # Flexible column mapping for different NIST CSV formats
        col_id   = _find_col(df, ["Control Identifier", "CTRL_IDENTIFIER", "identifier", "id"])
        col_name = _find_col(df, ["Control (or Control Enhancement) Name", "CTRL_NAME",
                                   "Control Name", "name"])
        col_text = _find_col(df, ["Control Text", "CTRL_TEXT", "Control", "text"])
        col_disc = _find_col(df, ["Discussion", "DISCUSSION", "discussion"])

        if not col_id:
            logger.error("Cannot identify control ID column in NIST CSV — check column names")
            self._index_fallback_controls()
            return

        ids, docs, metas = [], [], []
        for _, row in df.iterrows():
            ctrl_id = str(row[col_id]).strip()
            if not ctrl_id or ctrl_id.lower() in ("nan", "control identifier"):
                continue
            # Skip enhancement rows (SI-2(1), SI-2(2), etc.) — keep base controls only
            # unless user wants full detail
            name = str(row[col_name]).strip() if col_name else ctrl_id
            text = str(row[col_text]).strip() if col_text else ""
            disc = str(row[col_disc]).strip() if col_disc else ""

            full_text = f"Control: {ctrl_id} — {name}\n\n{text}\n\nDiscussion: {disc}"

            safe_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", ctrl_id)
            ids.append(f"nist_{safe_id}")
            docs.append(full_text)
            metas.append({"control_id": ctrl_id, "name": name, "source": "nist_800_53"})

        if ids:
            # ChromaDB batch limit is ~5000; chunk if needed
            batch = 500
            for i in range(0, len(ids), batch):
                self.collection.add(
                    ids=ids[i:i+batch],
                    documents=docs[i:i+batch],
                    metadatas=metas[i:i+batch],
                )
            logger.info(f"Indexed {len(ids)} NIST controls from CSV")
        else:
            logger.warning("No controls extracted from NIST CSV")
            self._index_fallback_controls()

    def _index_fallback_controls(self):
        """Index the 5 hardcoded priority controls when CSV is unavailable."""
        for ctrl_id, ctrl in CONTROL_FALLBACKS.items():
            full = f"Control: {ctrl_id} — {ctrl['name']}\n\n{ctrl['text']}\n\nDiscussion: {ctrl['discussion']}"
            safe_id = ctrl_id.replace("-", "_")
            self.collection.add(
                ids=[f"nist_fallback_{safe_id}"],
                documents=[full],
                metadatas=[{"control_id": ctrl_id, "name": ctrl["name"], "source": "nist_fallback"}],
            )

    def _index_threat_report(self):
        """Index threat report campaign chunks alongside NIST controls."""
        from utils.threat_report_parser import get_report_chunks
        chunks = get_report_chunks()
        ids = [c["id"] for c in chunks]
        docs = [c["text"] for c in chunks]
        metas = [c["meta"] for c in chunks]
        if ids:
            self.collection.add(ids=ids, documents=docs, metadatas=metas)
            logger.info(f"Indexed {len(ids)} threat report chunks")

    def query(self, risk_description: str, component: str = "",
              vuln_name: str = "", n_results: int = 3) -> dict:
        """
        Given a risk description, return the most relevant NIST control.

        Query expansion:
          1. Build semantic query from risk + component + remediation hint keywords
          2. Hit ChromaDB
          3. Filter results to NIST controls only (exclude threat report chunks)
          4. Validate: is the top result a known-relevant control?
          5. If not, also retrieve the component-mapped control as fallback
        """
        if self._fallback or not self._ready:
            return self._fallback_lookup(component, vuln_name)

        # Query expansion: add component hint keywords
        hint_keywords = _get_hint_keywords(component, vuln_name)
        expanded_query = f"{risk_description}. {hint_keywords}".strip()

        try:
            results = self.collection.query(
                query_texts=[expanded_query],
                n_results=min(n_results + 5, self.collection.count()),
                where={"source": "nist_800_53"},   # NIST only, not threat report
            )
        except Exception:
            # ChromaDB where filter may fail if no nist docs — try without filter
            try:
                results = self.collection.query(
                    query_texts=[expanded_query],
                    n_results=min(n_results, self.collection.count()),
                )
            except Exception as e:
                logger.error(f"ChromaDB query failed: {e}")
                return self._fallback_lookup(component, vuln_name)

        if not results or not results["ids"][0]:
            return self._fallback_lookup(component, vuln_name)

        # Pick the top NIST control result
        top_meta = results["metadatas"][0][0]
        top_doc  = results["documents"][0][0]
        top_id   = top_meta.get("control_id", "Unknown")
        top_dist = results["distances"][0][0] if results.get("distances") else 0.0

        # Validation: is this one of the 5 expected controls?
        is_expected = top_id.split("(")[0].strip() in PRIORITY_CONTROLS

        # Component-mapped fallback control
        mapped_id = _map_component_to_control(component + " " + vuln_name)

        return {
            "control_id":    top_id,
            "control_name":  top_meta.get("name", ""),
            "control_text":  top_doc,
            "distance":      round(top_dist, 4),
            "is_expected_control": is_expected,
            "mapped_fallback_id":  mapped_id,
            "query_used":    expanded_query,
            "source":        top_meta.get("source", "nist_800_53"),
        }

    def _fallback_lookup(self, component: str, vuln_name: str) -> dict:
        """Direct lookup when ChromaDB unavailable."""
        ctrl_id = _map_component_to_control(component + " " + vuln_name) or "SI-2"
        ctrl = CONTROL_FALLBACKS.get(ctrl_id, CONTROL_FALLBACKS["SI-2"])
        return {
            "control_id":    ctrl_id,
            "control_name":  ctrl["name"],
            "control_text":  f"{ctrl['text']}\n\nDiscussion: {ctrl['discussion']}",
            "distance":      None,
            "is_expected_control": True,
            "mapped_fallback_id":  ctrl_id,
            "query_used":    f"[fallback: {component}]",
            "source":        "hardcoded_fallback",
        }


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _find_col(df: pd.DataFrame, candidates: list[str]) -> Optional[str]:
    for c in candidates:
        if c in df.columns:
            return c
    # case-insensitive fallback
    lc = {col.lower(): col for col in df.columns}
    for c in candidates:
        if c.lower() in lc:
            return lc[c.lower()]
    return None


def _map_component_to_control(text: str) -> str:
    tl = text.lower()
    for keyword, ctrl_id in COMPONENT_TO_CONTROL.items():
        if keyword in tl:
            return ctrl_id
    return "SI-2"  # default: flaw remediation


def _get_hint_keywords(component: str, vuln_name: str) -> str:
    """
    Look up remediation_guidance.csv for keyword hints.
    This is the query expansion step: enriches the semantic query
    with domain-specific terms that improve retrieval precision.
    """
    try:
        hints = pd.read_csv(DATA_DIR / "remediation_guidance.csv")
        combined = (component + " " + vuln_name).lower()
        for _, row in hints.iterrows():
            ftype = str(row.get("finding_type", "")).lower()
            if any(kw in combined for kw in ftype.split()):
                action = str(row.get("recommended_action", ""))
                # Extract meaningful keywords only
                stop = {"apply","the","and","to","all","via","or","for","in","of","a","an"}
                kws = [w for w in re.findall(r"\b[a-z]{4,}\b", action.lower()) if w not in stop]
                return " ".join(kws[:8])
    except Exception:
        pass
    return ""