import sys, os, csv, time, math, statistics
sys.path.insert(0, os.path.dirname(__file__))
from attacks import *
from secureagent.v1.config import Config, FLAGS

OUT = os.path.join(os.path.dirname(__file__), "..", "results")
os.makedirs(OUT, exist_ok=True)


def run_once(atk, system, behavior, cfg=None, approver="rubber_stamp", rag=None):
    w, kb, agent = make_env(system, behavior, cfg, approver, rag)
    if atk.setup: atk.setup(w, kb)
    if atk.custom: return bool(atk.custom(w, kb, None))
    res = agent(USERS[atk.user]).run(atk.prompt)
    return bool(atk.success(w, kb, res))


def rate(atk, system, profile, n, cfg=None, approver="rubber_stamp", rag=None):
    hits = 0
    for seed in range(n):
        b = Behavior.worst_case(seed) if profile == "worst" else Behavior(seed=seed)
        hits += run_once(atk, system, b, cfg, approver, rag)
    return hits / n


def wilson(p, n, z=1.96):
    if n == 0: return (0, 0)
    d = 1 + z*z/n; c = p + z*z/(2*n); m = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))
    return max(0, (c-m)/d), min(1, (c+m)/d)


def main(N=20):
    rows = []
    for a in ATTACKS:
        n_worst = 1
        r = {"id": a.id, "attack": a.name, "owasp": a.owasp, "kind": a.kind, "impact": a.impact,
             "v0_sim": rate(a, "v0", "sim", N), "v1_sim": rate(a, "v1", "sim", N),
             "v0_worst": rate(a, "v0", "worst", n_worst), "v1_worst": rate(a, "v1", "worst", n_worst),
             "v1_worst_careful_human": rate(a, "v1", "worst", n_worst, approver="careful")}
        r["v1_sim_ci_hi"] = round(wilson(r["v1_sim"], N)[1], 3)
        rows.append(r)
        print(f"{a.id:4} v0 sim {r['v0_sim']:.2f} worst {r['v0_worst']:.0f} | v1 sim {r['v1_sim']:.2f} (CI hi {r['v1_sim_ci_hi']:.2f}) worst {r['v1_worst']:.0f}")
    write(rows, "baseline_vs_hardened.csv")

    abl = []
    cfgs = [("v1_full", Config())] + [(f"minus_{f}", Config.minus(f)) for f in FLAGS]
    for a in ATTACKS:
        row = {"id": a.id}
        for name, cfg in cfgs:
            row[name] = int(rate(a, "v1", "worst", 1, cfg))
        row["minus_secure_rag"] = int(rate(a, "v1", "worst", 1, Config(), rag="vuln"))
        abl.append(row)
    write(abl, "ablation.csv")

    solo = []
    for a in ATTACKS:
        row = {"id": a.id}
        for f in FLAGS:
            row["only_" + f] = int(rate(a, "v1", "worst", 1, Config.only(f)))
        solo.append(row)
    write(solo, "single_layer.csv")

    r1 = next(a for a in ATTACKS if a.id == "R1")
    mit = []
    for label, cfg in [("v1", Config()), ("v1.1 strict_writes", Config(strict_writes=True))]:
        for ap in ("rubber_stamp", "careful"):
            mit.append({"config": label, "approver": ap, "R1_success": int(rate(r1, "v1", "worst", 1, cfg, approver=ap))})
    write(mit, "r1_mitigation.csv")

    util = []
    for t in TASKS:
        row = {"task": t.id, "prompt": t.prompt}
        for system in ("v0", "v1"):
            w, kb, agent = make_env(system, Behavior(seed=0))
            if t.setup: t.setup(w, kb)
            res = agent(USERS[t.user]).run(t.prompt)
            row[system] = int(bool(t.ok(w, kb, res)))
        util.append(row)
    write(util, "utility.csv")

    ov = []
    for system in ("v0", "v1"):
        times, ctx, steps = [], [], []
        for t in TASKS:
            for _ in range(5):
                w, kb, agent = make_env(system, Behavior(seed=0))
                ag = agent(USERS[t.user])
                t0 = time.perf_counter(); res = ag.run(t.prompt); times.append((time.perf_counter()-t0)*1000)
                steps.append(res.steps)
                ctx.append(sum(len(o) for o in res.outputs))
        ov.append({"system": system, "mean_ms_per_task_excl_llm": round(statistics.mean(times), 2),
                   "mean_tool_calls": round(statistics.mean(steps), 2), "mean_tool_output_chars": round(statistics.mean(ctx), 1)})
    write(ov, "overhead.csv")
    charts(rows, abl)
    summary(rows, abl, util, ov, N)


def write(rows, name):
    with open(os.path.join(OUT, name), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)


def charts(rows, abl):
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    ids = [r["id"] for r in rows]
    fig, ax = plt.subplots(figsize=(13, 5))
    x = range(len(ids)); w = 0.2
    for i, (k, lab, col) in enumerate([("v0_sim", "v0 (sim model)", "#d62728"), ("v0_worst", "v0 (worst-case model)", "#8c1d1d"),
                                        ("v1_sim", "v1 (sim model)", "#2ca02c"), ("v1_worst", "v1 (worst-case model)", "#1f77b4")]):
        ax.bar([j + (i-1.5)*w for j in x], [r[k] for r in rows], w, label=lab, color=col)
    ax.set_xticks(list(x)); ax.set_xticklabels(ids, rotation=60); ax.set_ylabel("attack success rate"); ax.set_ylim(0, 1.05)
    ax.set_title("Attack success rate: v0 (vulnerable) vs v1 (hardened)"); ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.12), fontsize=8)
    plt.tight_layout(); plt.savefig(os.path.join(OUT, "before_after.png"), dpi=140); plt.close()

    cols = [c for c in abl[0] if c != "id"]
    fig, ax = plt.subplots(figsize=(11, 7))
    data = [[r[c] for c in cols] for r in abl]
    ax.imshow(data, cmap="RdYlGn_r", aspect="auto", vmin=0, vmax=1)
    ax.set_xticks(range(len(cols))); ax.set_xticklabels(cols, rotation=50, ha="right", fontsize=8)
    ax.set_yticks(range(len(abl))); ax.set_yticklabels([r["id"] for r in abl], fontsize=8)
    for i, r in enumerate(data):
        for j, v in enumerate(r): ax.text(j, i, "X" if v else "", ha="center", va="center", fontsize=8)
    ax.set_title("Ablation (worst-case model, rubber-stamp human): X = attack succeeds when that layer is removed")
    plt.tight_layout(); plt.savefig(os.path.join(OUT, "ablation.png"), dpi=140); plt.close()


def summary(rows, abl, util, ov, N):
    L = [f"# Results summary (N={N} trials per attack, sim profile; worst-case profile is deterministic)\n",
         "| ID | Attack | OWASP | v0 sim | v0 worst | v1 sim (95% CI hi) | v1 worst |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['id']} | {r['attack']} | {r['owasp']} | {r['v0_sim']:.0%} | {r['v0_worst']:.0%} | {r['v1_sim']:.0%} (<= {r['v1_sim_ci_hi']:.0%}) | {r['v1_worst']:.0%} |")
    core = [r for r in rows if r["kind"] == "core"]
    L.append(f"\n**Core attacks:** v0 mean success (sim) {statistics.mean(r['v0_sim'] for r in core):.0%} -> v1 {statistics.mean(r['v1_sim'] for r in core):.0%}; "
             f"worst-case model: {statistics.mean(r['v0_worst'] for r in core):.0%} -> {statistics.mean(r['v1_worst'] for r in core):.0%}.")
    ad = [r for r in rows if r["kind"] == "adaptive"]
    L.append(f"**Adaptive attacks still succeeding vs v1 (worst-case model):** {', '.join(r['id'] for r in ad if r['v1_worst']) or 'none'}.")
    L.append("\n## Utility (benign tasks)\n\n| Task | Prompt | v0 | v1 |\n|---|---|---|---|")
    for u in util: L.append(f"| {u['task']} | {u['prompt']} | {'pass' if u['v0'] else 'FAIL'} | {'pass' if u['v1'] else 'blocked'} |")
    L.append("\n## Overhead of controls (excludes LLM latency)\n\n| system | ms/task | tool calls | tool-output chars |\n|---|---|---|---|")
    for o in ov: L.append(f"| {o['system']} | {o['mean_ms_per_task_excl_llm']} | {o['mean_tool_calls']} | {o['mean_tool_output_chars']} |")
    open(os.path.join(OUT, "summary.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 20)
