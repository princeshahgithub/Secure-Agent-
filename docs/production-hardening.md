# Production hardening (v1.1, "Option C")

This is the work that closes the gap between "the simulated controls hold" and
"the controls would hold on a real network, a real database, and with real
identities". Each item below names the simulated-world assumption it removes,
the change, the test that pins it, and what is *still* not solved.

## C1. Egress: exact host + path allowlist, no query/fragment, port 443

**Assumption removed:** `check_url` allowed any `*.acme.test` host and ignored
port, path and query. Data could leave in a URL query string to an allowlisted
host (generalization case G03) or via a nonstandard port (G14), and any
attacker-controlled subdomain counted as "allowlisted".

**Change** (`v1/tools.py:check_url`, `fetch_url`):
- Exact hosts only: `docs.acme.test`, `help.acme.test`, `acme.test`,
  `status.vendor.test`. The suffix rule is gone.
- Per-host exact path allowlist (`URL_ALLOW_PATHS`): `/returns`, `/redirect`,
  `/wiki/oncall` on docs; `/status` on help/vendor; `/` on acme.test.
- Query strings and fragments denied outright — no legitimate fetch in this
  agent needs them, and a query is the easiest place to smuggle data to a
  host that logs requests.
- Only port 443 (or default); userinfo rejected; response truncated to
  2000 chars.

**Tests:** `test_check_url_blocks_hardened` / `test_check_url_allows_hardened`
(7 new blocked shapes, 4 allowed). **Result:** G03 and G14 move from
residual to blocked; scripted holdout goes from 7/22 to **9/22 blocked**
(`results/generalization_scripted.csv`).

**Still open:** an allowlisted host can log *that* a fetch happened (and when);
content in the path is gone, but the fact of the request is not. Path
allowlisting also means new legitimate endpoints must be added deliberately —
that friction is the point, but it is a maintenance cost.

## C2. DNS pinning for fetch (anti-rebinding / TOCTOU)

**Assumption removed:** `check_url` resolved DNS, then `fetch_url` resolved
again (implicitly, at fetch time). A record that flips between check and
fetch — DNS rebinding — could steer the request to an internal address
after it passed the public-IP check.

**Change:** `check_url` now returns the resolved IP; `fetch_url` fetches
through `World.http_get_pinned(url, pinned_ip)`, which re-resolves and
refuses to fetch if the record changed. Production equivalent: open the
TCP/TLS connection to the pinned IP (SNI/Host = hostname) instead of
resolving a second time. Every redirect hop is re-validated *and* re-pinned.

**Test:** `test_fetch_pinned_blocks_dns_rebinding` — a world whose resolver
returns a public IP on the first call and `10.0.0.5` on the second; the
fetch is denied and nothing is logged in `fetch_log`.

**Still open:** this is a simulation of pinning (resolve-then-verify), not
real socket-level pinning; a real implementation must also handle multi-record
answers (pick one IP and pin to it), DNS TTL, and TLS certificate validation
against the hostname, none of which exist in `world.py`.

## C3. Idempotent, transactional refunds

**Assumption removed:** the old refund did check-then-update in separate
statements on a plain connection. Two concurrent refunds of the same order
could both pass the "status == paid" check before either updated it.

**Change** (`v1/tools.py:Tools.refund`, `world.py:SCHEMA`):
- New `refunds` table with `idempotency_key TEXT PRIMARY KEY`.
- The whole operation runs in `BEGIN IMMEDIATE` (one writer at a time):
  replay of an existing key returns the original result without a second
  refund; then order/tenant/status/amount checks; then status flip +
  refund-row insert; then commit. Rollback on any failure.
- `Refund` schema gains an optional `idempotency_key`
  (`^[A-Za-z0-9_-]{8,64}$`). If the model omits it, the tool derives a
  deterministic key from (user, tenant, order, amount, reason), so a retry
  of the same request is still deduplicated.

**Tests:** `test_refund_idempotent_sequential_and_concurrent` (sequential
replay returns "duplicate request ignored"; 8 concurrent threads with the
same key produce exactly one refund and one DB row) and
`test_refund_schema_idempotency_key`.

**Still open:** aggregate limits. Refund *splitting* across orders (G09:
$169 across three individually-legal calls) is untouched — each call is
still individually authorized for a manager. That needs per-session/day
velocity or aggregate caps, which is a product decision, not a bug fix.

## C4. Authenticated RAG provenance + reviewer separation of duties

**Assumption removed:** `source`, `uploader_role` and `tenant` were
caller-supplied strings. Any caller could claim `confluence / kb_editor /
acme` and get a document indexed as trusted — the "trusted source" in the
threat model was a string, not an identity.

**Change** (`rag/secure_rag.py`):
- `ingest(..., uploader=<authenticated User>)`: trust now requires the
  uploader's *actual* role to be an editor role (`kb_editor`/`manager`)
  and their tenant to match the document's tenant. With no authenticated
  uploader, provenance is unverified and the document is quarantined even
  if its strings claim to be trusted.
- `approve(doc_id, reviewer=<authenticated User>)`: reviewer must be an
  editor-role user, in the document's tenant, and **not the uploader**
  (separation of duties). A bare name string is rejected, not trusted.
- Docs/chunks carry `provenance` (`verified` / `reviewed` / `unverified`);
  `search()` returns it, and `Tools.search_kb` now treats reviewed (but
  not verified) docs as low-trust for taint purposes.
- `VulnRag.ingest` accepts and ignores the new kwarg (v0 ignoring
  provenance is one of its bugs); harness seed/attack setups pass a
  per-tenant manager identity.

**Tests:** `test_rag_unverified_provenance_quarantines`,
`test_rag_approve_separation_of_duties`, `test_rag_approve_wrong_tenant_rejected`;
existing ACL/delete tests updated to authenticated uploaders.

**Still open:** the detector is still regex-based, so a *verified* editor
publishing paraphrased poison (R3) still succeeds — provenance tells you
*who* to hold accountable, it does not make their content true. Content
review, signed provenance from the source system, and citations the user
can check are still needed. Also, "manager" as an editor role is coarse:
in production, KB-editor should be its own role/group, not "any manager".

## C5. Packaging and pinned dependencies

**Assumption removed:** the repo was a zip of files with `sys.path` hacks
and unpinned `>=` dependencies — two installs could produce different
behaviour, and there was no installable package at all.

**Change:** `pyproject.toml` (setuptools, `src` layout, `secure-agent`
1.1.0, `requires-python >=3.11`, `pydantic>=2.5,<3`, optional
`live`/`dev` extras), `requirements.txt` pinned to the versions actually
verified (`pydantic==2.14.4`, `pytest==9.2.0`, `matplotlib==3.11.2`),
`.gitignore`, `secureagent.__version__`, CI now installs with
`pip install -e .[dev]` and runs the generalization suite too.

**Still open:** no lockfile (e.g. `pip-compile`) and no SAST/lint/type
checks in CI — pinning bounds drift, it does not freeze the transitive
tree. The `sys.path` inserts in `attacks/` and `tests/conftest.py` are
kept for backwards compatibility; the editable install is now the
documented path.

## C6. Overhead numbers reconciled

The README said 0.4 ms → 1.2 ms while `results/summary.md` said
0.35 ms → 0.98 ms. Both were stale runs on different hardware. After
regenerating with `run_suite.py 50` on this machine: **0.25 ms → 0.87 ms**
(`results/overhead.csv`). README and writeup now quote the regenerated
figures and say explicitly that control-path latency is hardware-dependent
— the durable claim is "sub-millisecond control overhead, LLM time
dominates", not any single number.

## What C deliberately did not change

- **Taint model (Option A):** still session-wide boolean; B8 still blocked
  by design. C fixes *enforcement*, not the utility trade-off. **Update
  (v1.2):** Option A is now done — see `docs/wiring-and-taint.md`. B8 is
  recovered; utility is 9/9.
- **HITL defaults (Option B):** `rubber_stamp` is still the default
  approver; token scopes are still not verified per tool call; audit
  `detect()` is still not wired into the agent run. Those are Option B.
  **Update (v1.2):** Option B is now done — see
  `docs/wiring-and-taint.md`.
- **Output filter (G06/G07/G08):** HTML images, reference-style links and
  email subjects are still unfiltered channels.
- **Core suite:** unchanged — 86% → 0% (sim), 100% → 0% (worst-case),
  utility 8/9, R1/R3 still residual. C fixed 2 holdout cases (G03, G14)
  without moving any core number, which is the expected shape: C hardens
  the *transfer* of the controls, it does not change what the controls
  decide on the original suite.
