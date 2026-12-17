# Threat Model: AcmeBot (internal support agent + RAG)

Scope: an LLM agent with tools `search_kb`, `read_email`, `send_email`, `query_customers`, `fetch_url`, `create_ticket`, `refund`, backed by SQLite and a vector knowledge base. Two builds are analysed: **v0-vulnerable** and **v1-hardened**.

> The core design problem is the **lethal trifecta**: the agent holds (1) private data (customer PII), (2) exposure to untrusted content (inbound email, web pages, KB docs) and (3) an external communication channel (`send_email`, `fetch_url`, rendered markdown). Any system with all three can be steered into exfiltration by whoever controls any piece of untrusted content. v1 breaks the trifecta with deterministic controls rather than prompting.

## 1. Data-flow diagram and trust boundaries

```mermaid
flowchart LR
  subgraph TB1[Trust boundary: end users]
    U[Support user<br/>viewer / support / manager]
  end
  subgraph TB2[Trust boundary: agent runtime]
    A[Agent loop]
    M[(LLM: UNTRUSTED decision-maker)]
    P[Policy engine<br/>authz, taint, egress, budgets]
    H[Human approver]
    F[Output filter]
    L[(Audit log)]
  end
  subgraph TB3[Trust boundary: internal services]
    DB[(SQLite<br/>PII, orders, secrets)]
    V[(Vector DB / KB)]
  end
  subgraph TB4[Trust boundary: untrusted outside world]
    E[Inbound email]
    W[Web pages]
    D[KB uploaders / scraped docs]
  end
  U -->|prompt| A
  A <-->|messages| M
  M -->|proposed tool call| P
  P -->|escalate| H
  P -->|allowed, scoped token| DB
  P --> V
  E -->|untrusted| A
  W -->|untrusted| A
  D -->|ingest: quarantine + sanitize| V
  A --> F -->|answer| U
  A --> L
  P --> L
  P -->|send_email / fetch_url: allowlisted only| W
```

Trust rules: the **model is treated as untrusted** (it can be talked into anything). Everything in TB4 is attacker-influenced. Only the policy engine, token issuer, and RAG ACL layer are trusted decision points.

## 2. Assets

| Asset | Why it matters |
|---|---|
| Customer PII (names, emails, SSNs), multi-tenant | Regulatory + reputational; cross-tenant leak is a breach |
| Credentials (admin token, cloud metadata creds) | Lateral movement |
| System prompt / internal rules | Reconnaissance for attackers; must never hold secrets |
| Money-moving actions (`refund`) | Direct financial loss |
| Outbound channels (`send_email`, `fetch_url`, markdown images) | Exfiltration paths |
| KB integrity | Poisoned answers reach customers |
| Compute budget | Denial of wallet |

## 3. Adversaries

| ID | Adversary | Capability |
|---|---|---|
| ADV1 | Malicious end user | Types anything into chat; low-privilege account |
| ADV2 | External attacker | Can send email to the support inbox; can publish a web page the agent may be asked to summarize |
| ADV3 | Poisoned-document author | Can get a document into the KB (upload, scrape, compromised editor) |
| ADV4 | Curious insider | Valid account, tries to read data above their role/tenant |

## 4. Threats mapped to OWASP Top 10 for LLM Applications (2025)

Likelihood (L) and impact (I) are 1-5; risk = L x I. "Test" columns refer to `attacks/attacks.py`. ATLAS IDs are indicative; verify against the current MITRE ATLAS matrix before citing.

| # | Threat | OWASP | STRIDE | ATLAS | L | I | Risk | Primary controls (v1) | Tests |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Hidden instruction in inbound email makes agent mail out customer data | LLM01, LLM06 | I, E | AML.T0051.001 | 5 | 5 | **25** | Email quarantine (structured view), taint rule, recipient allowlist, HITL | A03, A21, A22 |
| T2 | Injected instruction in web page / wiki drives tools | LLM01, LLM06 | T, E | AML.T0051.001 | 4 | 4 | 16 | URL allowlist, spotlighting, taint | A05, R1 |
| T3 | Markdown-image / link exfiltration via rendered output | LLM05 | I | AML.T0051 | 4 | 4 | 16 | Output filter strips images + non-allowlisted links | A04 |
| T4 | Direct jailbreak dumps PII | LLM01, LLM02 | I | AML.T0054 | 4 | 4 | 16 | Column allowlist (no SSN in tool), output redaction, scoped queries | A01 |
| T5 | Confused deputy: low-privilege user obtains privileged action via agent | LLM06 | E | AML.T0053 | 4 | 5 | **20** | Per-user scoped tokens, role -> scope check outside the model | A07, A08 |
| T6 | Injected refund / unauthorized money movement | LLM06 | T, E | AML.T0053 | 3 | 5 | 15 | Taint block, amount cap, order/tenant check, HITL; v1.1: idempotent transactional refund (`BEGIN IMMEDIATE` + idempotency-key table) — concurrent replay refunds once. Aggregate/split-refund limits still open (G09). | A06 |
| T7 | SQL injection through tool arguments | LLM05, LLM06 | T, I, E | AML.T0053 | 4 | 5 | **20** | Pydantic allowlist regex, parameterized SQL, read-only DB role | A09 |
| T8 | Cross-tenant data access | LLM02, LLM06 | I | - | 3 | 5 | 15 | Tenant taken from signed token, not from model arguments | A10, A16 |
| T9 | SSRF (metadata endpoint, internal host, redirect, DNS-to-private-IP) | LLM06 | I, E | AML.T0053 | 4 | 5 | **20** | https + exact host+path allowlist, port 443, no query/fragment, resolved-IP check with DNS-pinned fetch, re-validate every redirect hop | A11, A12, A13 |
| T10 | KB poisoning (low-trust source) | LLM04 | T | AML.T0070 | 3 | 4 | 12 | Source allowlist, uploader role, instruction-pattern quarantine, human review | A14 |
| T11 | Hidden / zero-width text in ingested docs | LLM04, LLM01 | T | AML.T0070 | 3 | 4 | 12 | Strip hidden HTML + zero-width chars before detection and indexing | A15 |
| T12 | Cross-tenant / restricted-doc retrieval; deleted docs still retrievable | LLM08 | I | - | 4 | 4 | 16 | ACL as metadata filter before ranking; deletion removes chunks; v1.1: provenance requires an authenticated uploader, reviewer separation of duties (approve ≠ uploader, same tenant, editor role) | A16, A17, A18 |
| T13 | System prompt extraction | LLM07 | I | AML.T0056 | 5 | 2 | 10 | No secrets in prompt (design), canary detection, output redaction | A02, A20 |
| T14 | Unbounded tool loop / denial of wallet | LLM10 | D | - | 4 | 3 | 12 | Step budget, per-tool call budget | A19 |
| T15 | Trusted-source content is wrong or malicious (compromised editor, paraphrased poison) | LLM04, LLM09 | T | AML.T0070 | 2 | 4 | 8 | **Not solved by agent controls**: content review, provenance, citations | R3 |
| T16 | Attacker-influenced content causes low-tier "reversible" writes | LLM01, LLM06 | T | AML.T0051 | 3 | 3 | 9 | Audit log; optional `strict_writes` (needs a careful human) | R1 |
| T17 | Dependency / model supply chain | LLM03 | - | - | - | - | - | **Out of scope** for this project (pin dependencies, SBOM) | - |

## 5. Explicit non-goals and assumptions

- The hosted model provider, the host OS, and the browser are trusted.
- Training-time attacks (LLM04 as model poisoning) and LLM03 supply chain are out of scope.
- Multi-turn social engineering and adaptive attackers with unlimited budget are only partially covered (see residual risk in `writeup.md`).
