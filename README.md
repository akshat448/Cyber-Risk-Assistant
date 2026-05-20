# TawasolPay — AI Cyber Risk Assistant

> **Hive Pro AI Internship Assignment** — A working system that ingests TawasolPay's vulnerability data, threat intelligence, and business context to produce a ranked, explainable top-5 risk picture grounded in NIST SP 800-53.

**Live URL:** `http://api-dms.ccstiet.com:8080/`

---

## What it does

TawasolPay's security team has 60 assets, 114 open vulnerabilities, 40 threat intel records, and 48 hours before a board briefing. No one has joined it all together. This system does that automatically.

The pipeline:
1. Joins all structured CSV data (assets → vulnerabilities → business services → threat intel)
2. Enriches with the live CISA KEV catalog ([Known Exploited Vulnerabilities (KEV) catalog](https://github.com/cisagov/kev-data))
3. Parses today's MDR advisory for active campaign signals
4. Scores every vulnerability with an SSVC-aligned 4-tier weighting model
5. Retrieves the most relevant NIST SP 800-53 control per risk via ChromaDB RAG
6. Generates a plain-English CISO-grade summary per risk via Groq/Llama-3.3-70b
7. Serves everything through a FastAPI backend and a single-page HTML dashboard

---

## Why not CVSS-only

The Phase 0 baselines (run `python run_all_baselines.py`) clearly show the problem. Ranking by CVSS alone puts a Confluence server (CVSS 10.0, Medium revenue, zero threat intel) at rank #1. The actual #1 risk is CitrixBleed (CVE-2023-4966) on the payment load balancer — CVSS 9.4, but actively exploited by IronVeil, linked to ALPHV/BlackCat ransomware, in the CISA KEV catalog, under PCI DSS scope, with no EDR installed. CVSS ordering gets this backward. The SSVC-aligned scorer gets it right.

---

## Setup

### Requirements

```bash
pip install -r requirements.txt
```

### Download NIST SP 800-53 (one-time)

```bash
cd data/
wget "https://csrc.nist.gov/CSRC/media/Projects/risk-management/800-53%20Downloads/800-53r5/NIST_SP-800-53_rev5_catalog_load.csv" -O nist_control.csv
```

### Environment variables

```bash
export GROQ_API_KEY="gsk_..."      # Free at console.groq.com (preferred LLM)
export GEMINI_API_KEY="..."        # Free at aistudio.google.com (fallback LLM)
```

The pipeline works without any API key — it falls back to deterministic template summaries.

### Run locally

```bash
uvicorn app:app --host 0.0.0.0 --port 8000
# Open http://localhost:8000 and click "Run Risk Analysis"
```

First run: ~2-3 minutes (KEV download + ChromaDB build + model download).  
Subsequent runs: ~10-15 seconds (cache hit on all three).

---

## Project structure

```
├── data/                         CSV data pack + NIST CSV + KEV cache
├── utils/
│   ├── data_loader.py            Shared joins across all phases
│   ├── kev_fetcher.py            CISA KEV with 4-level degradation fallback
│   ├── threat_report_parser.py   MDR advisory → structured signals + RAG chunks
│   ├── scorer_phase1.py          SSVC-aligned 4-tier scoring engine
│   └── nist_rag.py               ChromaDB RAG over NIST 800-53 + threat report
├── baselines/
│   ├── baseline_0a_cvss_only.py  Null model: sort by CVSS
│   ├── baseline_0b_cvss_exposure.py
│   └── baseline_0c_cvss_exposure_exploit.py
├── phase1/
│   ├── run_phase1.py             Full Phase 1 pipeline (CLI)
│   └── evaluate_phase1.py        Rank correlation vs baselines + manual calibration
├── frontend/index.html           Single-page dashboard
├── app.py                        FastAPI backend
├── llm_synthesizer.py            Groq/Gemini synthesis with strict system prompt
├── run_all_baselines.py          Side-by-side baseline comparison
└── requirements.txt
```

---

## Running the evaluation

```bash
# Phase 0: three baselines with side-by-side comparison
python run_all_baselines.py

# Phase 1 scoring only (no HuggingFace needed)
python utils/scorer_phase1.py

# Full pipeline with RAG
python phase1/run_phase1.py

# Evaluation: rank correlation vs baselines + manual calibration (Spearman ρ)
python phase1/evaluate_phase1.py
```

---

## Scoring model — weight justification

Weights follow the SSVC (Stakeholder-Specific Vulnerability Categorization) decision-tree ordering published by CISA (Spring et al., 2021 — doi:10.1186/s42400-020-00061-9). SSVC's primary nodes in order: **Exploitation → Exposure → Impact**. The weight tiers reflect this:

| Tier | Signals | Points |
|------|---------|--------|
| 1 — Exploitation | KEV+ransomware, KEV match, TI ransomware, MDR advisory, exploit maturity | +10 to +35 |
| 2 — Exposure | Internet-facing, no auth required | +8 to +20 |
| 3 — Business impact | Revenue criticality, compliance scope, customer-facing | +8 to +20 |
| 4 — Compensating controls | EDR missing (+15), stale asset (−8), no owner (−5) | −5 to +15 |
| Base | CVSS × 1.0 (tiebreaker only) | 0–10 |

Calibrated against 15 manually ranked vulnerabilities using SSVC decision logic. Spearman ρ = 0.697 (n=10 shared CVEs). The score table and calibration details are in `utils/scorer_phase1.py` and `phase1/evaluate_phase1.py`.

---

## Assignment Questions

### Q1 — What did you embed, and what did you query as structured records?

**Embedded into ChromaDB (semantic search):** The NIST SP 800-53 Rev 5 control catalog (~1,189 controls after loading the CSV) and the threat report campaign sections. Both are unstructured prose where meaning requires semantic similarity — a filter query cannot find "which of 1,000 controls best applies to an unpatched internet-facing Citrix load balancer with an active ransomware campaign." Each NIST control is a single document (control ID, name, text, and discussion). Each threat report campaign is a single document — kept whole rather than split by paragraph — because splitting would separate the CVE list from the IOC and TTP context, degrading retrieval quality.

**Queried as structured records (pandas joins and filters):** All five CSV files. They have discrete, known columns with explicit relationships — joining `vulnerabilities.csv` to `assets.csv` on `asset_id`, then to `business_services.csv` on `business_service`, and finally left-joining `threat_intelligence.csv` on `cve` — is faster, more precise, and more auditable than embedding these tables. Embedding structured data would waste retrieval capacity on fields that are already perfectly queryable with a filter.

The `remediation_guidance.csv` is used as a query expansion source: before hitting ChromaDB, we extract keywords from the hint CSV's `recommended_action` field and append them to the semantic query, improving retrieval precision without treating the one-liner hint as the answer.

---

### Q2 — Three specific ways the system can produce incorrect or misleading output

**1. Synthetic CVEs missing from CISA KEV.**  
CVEs prefixed CVE-SYN-* are fictional and will never appear in the live CISA KEV catalog. Therefore, a synthetic CVE representing an active ransomware campaign (per the threat intel CSV) misses out on the +35 KEV-verification bonus that a real, confirmed CVE receives. Mathematically, this means highly dangerous synthetic findings can be under-ranked relative to real CVEs with equivalent contextual signals.
- Current Mitigation: KEV matches are additive-only, never a prerequisite. A synthetic CVE can still score high via ransomware_any from the TI CSV (+25) and report_match from the MDR advisory (+10).
- Future Mitigation: Rather than relying on static, hardcoded point allocations, a future iteration would replace these heuristics with a dynamic Learning-to-Rank (LTR) model (e.g., XGBoost Ranker) trained on historical triage decisions to weigh these signals dynamically based on the dataset.

**2. RAG retrieving a semantically plausible but contextually wrong NIST control.**  
Semantic search over 1,189 dense government prose controls can return a thematically related but technically incorrect control. In our live output, a query about CitrixBleed (session token leak) retrieves SC-23(1) — Session Authenticity, which is actually the most precise control for that specific exploit mechanism, even though SI-2 (Flaw Remediation) is what the assignment hints at. The system logs a warning when retrieved controls fall outside the five priority IDs and also returns the component-mapped fallback. Mitigation: post-retrieval validation with explicit logging; the query expansion step (injecting keywords from `remediation_guidance.csv`) biases retrieval toward the expected control family.

**3. CISA KEV catalog unavailable at evaluation time.**  
If the CISA GitHub repository is unreachable or rate-limits the application when the evaluator clicks "Run Risk Analysis," the pipeline's live KEV enrichment step could fail. If unhandled, the scoring engine would lose all KEV-derived signals, potentially pushing confirmed real-world exploits down the ranking list. To mitigate this, the system is built to prevent silent failures. It first attempts to read from a local cache if it is less than 24 hours old. If this cache is stale or missing, the system attempts a live download from CISA. Should the live download fail, it falls back to the stale cache while logging a warning. Finally, if no cache exists, it defaults to a hardcoded fallback mapping of 14 pre-validated CVEs that cover all real CVEs in this dataset.

---

### Q3 — One thing to change with another day

The scoring weights are manually set heuristics anchored to the SSVC decision-tree ordering. They are defensible and calibrated against a 15-item manual ranking (Spearman ρ = 0.697), but they are still human-chosen numbers. The single most important improvement would be replacing them with a **Learning-to-Rank model** trained on labeled historical triage decisions. The approach: represent each vulnerability as a feature vector (CVSS, internet_exposed, exploit_available, ransomware_association, kev_match, revenue_impact_encoded, edr_missing, days_open, exploit_maturity, compliance_scope_encoded), collect 50–100 labeled rankings from a security analyst applying SSVC logic consistently, and fit a LambdaRank or XGBoost Ranker. The model's feature importances would replace the manual weights with learned ones, quantify which signals actually drive real analyst decisions, and provide a test/validation split for honest evaluation. The current n=15 manual ranking is too small for statistical significance — the p-value on ρ=0.697 is 0.025, which is marginal. A proper LTR dataset would resolve this.

---

## Tech stack

- **Scoring engine:** pandas, scipy (pure deterministic math, no LLM in the loop)
- **RAG:** ChromaDB + sentence-transformers (`all-MiniLM-L6-v2`, local GPU)
- **LLM synthesis:** Groq API (Llama-3.3-70b, free tier) with Gemini as fallback
- **Backend:** FastAPI + uvicorn
- **Frontend:** Single-page HTML/CSS/JS (no framework)
- **KEV catalog:** CISA GitHub (`cisagov/kev-data`), cached locally
- **NIST:** SP 800-53 Rev 5 CSV from csrc.nist.gov, embedded into ChromaDB

---

## Baseline comparison

| Rank | 0A CVSS-Only | Phase 1 SSVC-Aware |
|------|-------------|-------------------|
| 1 | CVE-2023-22518 Confluence (CVSS 10.0, Medium revenue, 0 TI matches) | CVE-2023-4966 CitrixBleed (KEV+ransomware, PCI DSS, EDR missing) |
| 2 | CVE-2023-22527 Confluence (CVSS 10.0, Medium revenue) | CVE-2023-4966 second load balancer (GDPR scope) |
| 3 | CVE-SYN-2024-0001 legacy-db (Internal only) | CVE-2024-55591 Fortinet VPN (CrimsonJackal, KEV+ransomware) |
| 4 | CVE-SYN-2024-0001 reporting (Internal only) | CVE-2024-55591 second VPN edge (same campaign) |
| 5 | CVE-2023-22527 internal-wiki (stale asset) | CVE-2024-27198 TeamCity (SilentForge, KEV, CI/CD secrets) |

Phase 1 vs 0A overlap: **0/5 CVEs shared.** The context-aware scorer produces a completely different list — and the new list correctly surfaces active ransomware campaigns targeting internet-facing payment infrastructure rather than internal servers.

---
