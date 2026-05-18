"""
app.py
------
Phase 2 — FastAPI web application for the TawasolPay AI Cyber Risk Assistant.

Endpoints:
  GET  /          → Serves the single-page HTML frontend
  POST /analyze   → Runs the full Phase 1 + LLM pipeline and returns JSON
  GET  /health    → Health check for deployment platforms

The pipeline is intentionally synchronous — analysis takes ~10–30s
(KEV download + scoring + RAG + LLM). A loading state is shown in the UI.

Environment variables:
  GROQ_API_KEY    — Groq API key (preferred LLM)
  GEMINI_API_KEY  — Gemini API key (fallback LLM)
  DATA_DIR        — Override path to CSV data directory

Run locally:
  uvicorn app:app --reload --port 8000
"""

import os
import sys
import logging
import traceback
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.encoders import jsonable_encoder
from dotenv import load_dotenv
load_dotenv()
import uvicorn

# ── Path setup ────────────────────────────────────────────────────────────────
# When deployed, the project root (containing utils/) must be on sys.path.
# Adjust this to match your repo layout.
ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(
    title="TawasolPay AI Cyber Risk Assistant",
    description="SSVC-aligned vulnerability prioritisation with NIST 800-53 RAG and LLM synthesis",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Lazy imports (keeps startup fast) ────────────────────────────────────────
_phase1_run   = None
_NISTRag      = None
_synthesize   = None


def _load_modules():
    global _phase1_run, _NISTRag, _synthesize
    if _phase1_run is None:
        from utils.scorer_phase1      import run_phase1_scoring
        from utils.nist_rag           import NISTRag
        from llm_synthesizer          import synthesize
        _phase1_run = run_phase1_scoring
        _NISTRag    = NISTRag
        _synthesize = synthesize


# ── Analysis endpoint ─────────────────────────────────────────────────────────

@app.post("/analyze")
async def run_analysis():
    """
    Full pipeline: Phase 1 scoring → NIST RAG → LLM synthesis.
    Returns structured JSON consumed by the frontend.
    """
    try:
        _load_modules()

        # Step 1: Score
        logger.info("Starting Phase 1 scoring…")
        top5, meta = _phase1_run(verbose=False)

        # Step 2: RAG
        logger.info("Building NIST RAG…")
        rag = _NISTRag()
        rag.build(force_rebuild=False)

        # Step 3: Build entries with NIST controls
        entries = []
        for _, row in top5.iterrows():
            query = (
                f"{row['vulnerability_name']} affecting {row.get('affected_component','')} "
                f"on internet-facing asset. "
                f"{'Ransomware-associated. ' if row.get('ransomware_any') else ''}"
                f"Business service: {row.get('business_service','')}. "
                f"Compliance: {row.get('compliance_scope','')}."
            )
            nist = rag.query(
                risk_description=query,
                component=str(row.get("affected_component", "")),
                vuln_name=str(row.get("vulnerability_name", "")),
            )

            # Build fallback summary (same as Phase 1 run_phase1.py)
            rw   = row.get("ransomware_any") or row.get("kev_ransomware")
            kev  = row.get("kev_match")
            edr  = row.get("edr_installed")
            exp  = row.get("exposed")
            actor = row.get("threat_actors","None")
            camp  = row.get("campaigns","None")
            svc   = row.get("business_service","Unknown")
            rev   = row.get("revenue_impact","Unknown")
            comp  = str(row.get("compliance_scope",""))

            parts = [
                f"Risk #{len(entries)+1}: {row['asset_name']} is running a vulnerable version of "
                f"{row.get('affected_component','the affected component')} ({row['cve']}) "
                f"with a CVSS score of {row['cvss']}."
            ]
            if exp:
                parts.append("This asset is internet-facing, making it directly reachable by external attackers.")
            if actor != "None":
                parts.append(
                    f"Threat actor {actor} ({camp}) is actively exploiting this vulnerability"
                    + (" and has been linked to ransomware deployment." if rw else ".")
                )
            if kev:
                parts.append("This CVE is listed in the CISA Known Exploited Vulnerabilities catalog, confirming active real-world exploitation.")
            if not edr:
                parts.append("The asset has no EDR installed, removing the primary detection and containment layer.")
            parts.append(
                f"This affects the {svc} business service (revenue impact: {rev})"
                + (f", which is under {comp} compliance scope." if comp and comp != "None" else ".")
            )

            ctrl_id   = nist.get("control_id", "SI-2")
            ctrl_name = nist.get("control_name", "Flaw Remediation")
            parts.append(
                f"NIST SP 800-53 {ctrl_id} ({ctrl_name}) applies: organisations must identify, "
                f"report, and remediate flaws within defined timeframes, prioritising "
                f"critical internet-exposed systems."
            )
            fallback_summary = " ".join(parts)

            entry = {
                "rank":         len(entries) + 1,
                "asset":        row.get("asset_name", row["asset_id"]),
                "asset_id":     row["asset_id"],
                "cve":          row["cve"],
                "vuln_name":    row["vulnerability_name"],
                "cvss":         float(row["cvss"]),
                "risk_score":   float(row["risk_score"]),
                "business_svc": row.get("business_service", "?"),
                "revenue":      row.get("revenue_impact", "?"),
                "compliance":   row.get("compliance_scope", "None"),
                "threat_actor": row.get("threat_actors", "None"),
                "campaign":     row.get("campaigns", "None"),
                "ransomware":   bool(row.get("ransomware_any") or row.get("kev_ransomware")),
                "kev_match":    bool(row.get("kev_match")),
                "internet":     bool(row.get("exposed")),
                "edr_missing":  not bool(row.get("edr_installed")),
                "nist_control": nist.get("control_id", "SI-2"),
                "nist_name":    nist.get("control_name", "Flaw Remediation"),
                "nist_text":    (nist.get("control_text","")[:500] + "..."),
                "nist_source":  nist.get("source",""),
                "evidence":     row.get("evidence", []),
                "summary":      fallback_summary,
                "component":    row.get("affected_component","?"),
                "vendor":       row.get("vendor_product","?"),
            }
            entries.append(entry)

        # Step 4: LLM synthesis
        logger.info("Running LLM synthesis…")
        llm_summaries = _synthesize(entries)
        for i, s in enumerate(llm_summaries):
            entries[i]["llm_summary"] = s

        payload = {
            "status": "ok",
            "meta": {
                "total_vulns_scored": int(meta.get("total_vulns_scored", 114)),
                "kev_source": str(meta.get("kev_source", "cache")),
                "mdr_matches": int(meta.get("report_cve_matches", 0)),
                "ti_noise": int(meta.get("ti_noise_count", 0)),
                "llm_used": (
                    "groq" if os.environ.get("GROQ_API_KEY")
                    else "gemini" if os.environ.get("GEMINI_API_KEY")
                    else "deterministic"
                ),
            },
            "risks": entries,
        }
                
        return JSONResponse(
            content=jsonable_encoder(payload)
        )

    except Exception as e:
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/health")
async def health():
    return {"status": "ok", "version": "2.0.0"}


@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    """Serve the embedded single-page app."""
    html_path = ROOT / "frontend" / "index.html"
    if html_path.exists():
        return HTMLResponse(html_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Frontend not found. Run from project root.</h1>", status_code=404)


if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), reload=False)