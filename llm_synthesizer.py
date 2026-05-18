"""
llm_synthesizer.py
------------------
Phase 2 — LLM synthesis layer.

Takes Phase 1 structured output (Top 5 risks + retrieved NIST controls)
and generates a CISO-grade plain-English paragraph for each risk using
a free-tier LLM (Groq / Llama-3.3-70b).

DESIGN PRINCIPLE: The LLM is ONLY a technical writer here.
It receives a fully structured, pre-ranked data packet and may ONLY
synthesise it into prose. It cannot:
  - Change the rankings
  - Invent vulnerabilities, actors, or controls not in the packet
  - Add CVSS scores, asset names, or CVE IDs not provided
  - Use phrases like "I think" or "possibly"

The system prompt enforces this with explicit constraints and a
structured output format to prevent hallucination drift.

Fallback: If GROQ_API_KEY is absent or the call fails, the function
returns the deterministic template summary from Phase 1 unchanged.
This ensures the pipeline never crashes due to LLM unavailability.
"""

import os
import json
import logging
import requests
from typing import Optional

logger = logging.getLogger(__name__)

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL   = "llama-3.3-70b-versatile"

SYSTEM_PROMPT = """You are a senior cybersecurity technical writer preparing a board-level risk briefing for a CISO at a fintech company.

Your ONLY job is to synthesize the structured risk data provided into a single, clear, professional paragraph (3-5 sentences) for each vulnerability entry.

STRICT RULES — violations will invalidate the entire report:
1. Do NOT change, reorder, or re-rank any risks. The rankings are fixed.
2. Do NOT invent, add, or imply any CVE IDs, asset names, threat actors, NIST controls, or CVSS scores that are not explicitly present in the data packet.
3. Do NOT use hedging language: never say "possibly", "might", "could potentially", "I believe", "it appears".
4. Do NOT repeat raw technical identifiers verbatim in every sentence — weave them naturally into prose.
5. Your output must be ONLY the paragraph — no preamble, no headers, no bullet points, no JSON, no markdown.
6. Write as if briefing a board member who understands finance and risk, but not deep technical jargon.
7. Always mention: (a) why this ranks here over lower-CVSS items, (b) what an attacker could do if successful, (c) the specific regulatory/revenue consequence, (d) the one most critical immediate action.
8. Tone: urgent but controlled. No hyperbole. The facts are alarming enough on their own."""


def build_risk_packet(rank: int, risk_data: dict, nist_control: dict, fallback_summary: str) -> str:
    """Serialize one risk entry into a structured text packet for the LLM."""
    rw_flag   = "YES — active ransomware campaign" if risk_data.get("ransomware") else "No"
    kev_flag  = "YES — confirmed in CISA KEV catalog" if risk_data.get("kev_match") else "No"
    edr_flag  = "MISSING — no endpoint detection/response installed" if risk_data.get("edr_missing") else "Installed"
    inet_flag = "YES — directly reachable from internet" if risk_data.get("internet") else "Internal only"

    evidence_lines = "\n  ".join(risk_data.get("evidence", []))

    return f"""=== RISK ENTRY #{rank} — DO NOT ALTER RANKING ===
Asset Name      : {risk_data.get('asset', 'Unknown')}
Asset ID        : {risk_data.get('asset_id', '?')}
Vulnerability   : {risk_data.get('vuln_name', '?')}
CVE ID          : {risk_data.get('cve', '?')}
CVSS Score      : {risk_data.get('cvss', '?')}
Composite Score : {risk_data.get('risk_score', '?')} (SSVC-weighted, not CVSS-only)
Business Service: {risk_data.get('business_svc', '?')}
Threat Actor    : {risk_data.get('threat_actor', 'None')}
Ransomware      : {rw_flag}
CISA KEV Match  : {kev_flag}
Internet Facing : {inet_flag}
EDR Status      : {edr_flag}
NIST Control    : {nist_control.get('control_id', 'SI-2')} — {nist_control.get('control_name', 'Flaw Remediation')}
NIST Guidance   : {nist_control.get('control_text', '')[:300]}

Score Rationale (deterministic, do NOT modify):
  {evidence_lines}

Fallback summary (improve upon this, do NOT contradict it):
{fallback_summary}
=== END RISK ENTRY #{rank} ==="""


def synthesize_with_llm(
    risk_entries: list[dict],
    api_key: Optional[str] = None,
) -> list[str]:
    """
    Takes a list of risk entry dicts (as produced by run_phase1.py)
    and returns a list of LLM-generated paragraph summaries.

    Each dict must have keys: rank, asset, asset_id, cve, vuln_name,
    cvss, risk_score, business_svc, threat_actor, ransomware, kev_match,
    internet, edr_missing, nist_control, nist_name, evidence, summary.

    Returns list of strings (one per risk). Falls back to Phase 1
    deterministic summary if LLM is unavailable.
    """
    key = api_key or os.environ.get("GROQ_API_KEY", "")
    if not key:
        logger.warning("GROQ_API_KEY not set — returning deterministic summaries")
        return [e.get("summary", "") for e in risk_entries]

    summaries = []
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }

    for entry in risk_entries:
        rank = entry["rank"]
        nist = {
            "control_id":   entry.get("nist_control", "SI-2"),
            "control_name": entry.get("nist_name", "Flaw Remediation"),
            "control_text": "",   # kept short to avoid token bloat
        }
        packet = build_risk_packet(rank, entry, nist, entry.get("summary", ""))

        payload = {
            "model":       GROQ_MODEL,
            "temperature": 0.2,     # low temperature for factual accuracy
            "max_tokens":  350,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": f"Write the synthesis paragraph for the following risk entry:\n\n{packet}"},
            ],
        }

        try:
            resp = requests.post(GROQ_API_URL, json=payload, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()
            text = data["choices"][0]["message"]["content"].strip()
            summaries.append(text)
            logger.info(f"LLM synthesis: Risk #{rank} complete ({len(text)} chars)")
        except Exception as e:
            logger.error(f"LLM call failed for Risk #{rank}: {e} — using fallback")
            summaries.append(entry.get("summary", ""))

    return summaries


# ── Gemini fallback (if Groq unavailable) ────────────────────────────────────

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent"


def synthesize_with_gemini(
    risk_entries: list[dict],
    api_key: Optional[str] = None,
) -> list[str]:
    """Gemini free-tier fallback when Groq is unavailable."""
    key = api_key or os.environ.get("GEMINI_API_KEY", "")
    if not key:
        logger.warning("GEMINI_API_KEY not set — returning deterministic summaries")
        return [e.get("summary", "") for e in risk_entries]

    summaries = []
    for entry in risk_entries:
        nist = {"control_id": entry.get("nist_control","SI-2"),
                "control_name": entry.get("nist_name","Flaw Remediation"),
                "control_text": ""}
        packet = build_risk_packet(entry["rank"], entry, nist, entry.get("summary",""))
        prompt = f"{SYSTEM_PROMPT}\n\nWrite the synthesis paragraph for:\n\n{packet}"

        payload = {"contents": [{"parts": [{"text": prompt}]}],
                   "generationConfig": {"temperature": 0.2, "maxOutputTokens": 350}}
        try:
            resp = requests.post(f"{GEMINI_URL}?key={key}", json=payload, timeout=30)
            resp.raise_for_status()
            text = resp.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
            summaries.append(text)
        except Exception as e:
            logger.error(f"Gemini call failed for Risk #{entry['rank']}: {e}")
            summaries.append(entry.get("summary",""))

    return summaries


def synthesize(risk_entries: list[dict]) -> list[str]:
    """
    Auto-selects LLM backend:
      1. Groq (GROQ_API_KEY set)
      2. Gemini (GEMINI_API_KEY set)
      3. Deterministic Phase 1 template (no key)
    """
    if os.environ.get("GROQ_API_KEY"):
        return synthesize_with_llm(risk_entries)
    if os.environ.get("GEMINI_API_KEY"):
        return synthesize_with_gemini(risk_entries)
    logger.warning("No LLM API key found — using deterministic summaries from Phase 1")
    return [e.get("summary", "") for e in risk_entries]