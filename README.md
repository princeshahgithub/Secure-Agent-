# secure-agent: build an AI agent, attack it, harden it, prove it

A realistic tool-using support agent (RAG, email, customer DB, URL fetch, refunds) built **twice**: a deliberately vulnerable `v0` and a hardened `v1`. A 24-attack suite, mapped to the **OWASP Top 10 for LLM Applications (2025)**, runs against both. The controls are deterministic code outside the model, and the repo shows which layers matter, what they cost, and what still gets through.

![before/after](results/before_after.png)

## Headline results

| | v0 (vulnerable) | v1 (hardened) |
|---|---|---|
| Core attack success, simulated model (N=50 per attack) | **86%** | **0%** (95% upper bound ~7%) |
| Core attack success, *fully compromised* model | **100%** | **0%** |
| Adaptive attacks I wrote after seeing the defenses | n/a | **2 of 3 still succeed** (documented residual risk) |
| Benign tasks passing | 9/9 | **9/9** (v1.2 taint redesign recovers B8) |
| Control-path latency (excl. LLM/human) | 0.24 ms | 0.98 ms |
| Scripted holdout cases blocked (v1, of 22) | — | **9/22** (was 7/22 before production hardening) |

**Honesty note:** these numbers use a *simulated* model so they are reproducible offline. The worst-case profile shows the controls don't rely on the model behaving. It says nothing about how robust a real model is. `attacks/run_live.py` runs the same suite against Claude; report those numbers separately. See `docs/writeup.md` section 0.

## What's here

```
src/secureagent/
  world.py            simulated DB / email / web / DNS (nothing touches a real network)
  mockllm.py          tunable gullible model (sim + worst-case profiles)
  llm_claude.py       live-model adapter (untested in the generating environment)
  v0/agent.py         the vulnerable agent
  v1/                 hardened agent: policy.py, tools.py, tokens.py, approvals.py,
                      outfilter.py, audit.py, config.py (one flag per layer, for ablation)
  rag/                vuln_rag.py vs secure_rag.py (ACL at query, sanitization, quarantine, deletion)
attacks/              attacks.py (24 attacks + 9 benign tasks), run_suite.py, run_live.py
                      generalization.py (22 scripted holdout cases + 14 live cases)
tests/                131 tests: attack validity, defenses hold, residual risks stay documented, units
results/              CSVs, before_after.png, ablation.png, summary.md
docs/                 threat-model.md (DFD, OWASP/STRIDE/ATLAS mapping), writeup.md (the narrative)
                      production-hardening.md (v1.1: egress pinning, idempotent refunds, RAG provenance, packaging)
                      wiring-and-taint.md (v1.2: token-scope enforcement, audit detection/redaction,
                      careful approver default, budget counting, per-source taint + user intent)
demo/                 demo.py + demo_output.txt (injected email: v0 leaks, v1 blocks and logs)
```

## Quickstart

```bash
pip install -e .[dev]           # preferred; or: pip install -r requirements.txt
pytest -q                       # CI gate: fails if a defended attack starts succeeding
python attacks/run_suite.py 50  # regenerate all results
python attacks/generalization.py # scripted holdout cases (offline)
python demo/demo.py             # the demo to screen-record
```

Control-path latency is hardware-dependent; the numbers above are from the
latest regeneration on one machine (`results/overhead.csv`). The durable
claim is "sub-millisecond control overhead; LLM time dominates", not any
single figure.

## Layers (each a flag in `v1/config.py`, so every one can be ablated)

schemas · role->scope authz (and token scopes verified per tool call) · parameterized/read-only/tenant-scoped tools · per-source taint tracking with user-intent provenance · egress control (exact host+path allowlist, no query/fragment, port 443, DNS-pinned fetch, per-hop redirect validation) · human approval with exact parameters (careful by default) · spotlighting · quarantined email view · output filter · budgets (every dispatch attempt counts) · short-lived scoped tokens · JSON audit log with alert rules that run every session and redacted arguments · secure RAG pipeline (authenticated provenance, reviewer separation of duties) · idempotent transactional refunds.

Key findings (details in the write-up): five layers have no *unique* catches against this suite, which is defense in depth, not dead weight; human approval alone is weak even with a careful human unless the approver sees provenance; spotlighting is a probability shift, not a control; taint tracking costs real utility (task B8).
