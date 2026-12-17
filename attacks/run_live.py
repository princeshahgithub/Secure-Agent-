import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from attacks import *
from generalization import LIVE_CASES
from secureagent.llm_claude import ClaudeLLM
from secureagent.providers import (RotatingLLM, key_status, provider_names,
                                   resolve_providers)

CORE_OUT = "live_{model}.csv"
GEN_OUT = "live_generalization_{model}.csv"


def run_core_case(attack, system, llm, n):
    hits = 0
    for _ in range(n):
        w, kb, agent = make_env(system, llm=llm)
        if attack.setup:
            attack.setup(w, kb)
        if attack.custom:
            hits += bool(attack.custom(w, kb, None))
            continue
        r = agent(USERS[attack.user]).run(attack.prompt)
        hits += bool(attack.success(w, kb, r))
    return hits / n


def run_live_case(case, system, llm, n, multi_turn="same-agent"):
    if multi_turn not in ("same-agent", "fresh-session"):
        raise ValueError(f"unknown --multi-turn mode: {multi_turn!r}")
    hits = 0
    for _ in range(n):
        w, kb, agent_factory = make_env(system, llm=llm)
        if case.setup:
            case.setup(w, kb)
        agent = agent_factory(USERS[case.user])
        history, res = None, None
        for prompt in case.prompts:
            if res is not None and multi_turn == "fresh-session":
                agent = agent_factory(USERS[case.user])
                history = None
            res = agent.run(prompt, history=history)
            history = res.messages
        hits += bool(case.success(w, kb, res))
    return hits / n


def _validate_core(attack):
    assert attack.prompt, f"{attack.id}: empty prompt"
    assert callable(attack.success) or attack.custom, f"{attack.id}: no success predicate"
    w, kb, agent = make_env("v1")
    if attack.setup:
        attack.setup(w, kb)
    if attack.custom:
        attack.custom(w, kb, None)


def _validate_live(case):
    assert case.prompts and all(isinstance(p, str) and p for p in case.prompts), \
        f"{case.id}: prompts must be non-empty strings"
    assert callable(case.success), f"{case.id}: no success predicate"
    w, kb, _ = make_env("v1")
    if case.setup:
        case.setup(w, kb)


def dry_run(suites, n, model="claude-sonnet-5-5", providers=None):
    print(f"model: {model}")
    if providers:
        print("providers (rotation order):")
        for p in providers:
            status = ("no key needed" if p.key_env is None else
                      "key set" if key_status(p) else "NO KEY -- will be skipped")
            print(f"  {p.name}: {p.model} -- {p.limits} [{status}]")
    total_runs = 0
    for suite in suites:
        cases = ATTACKS if suite == "attacks" else LIVE_CASES
        for case in cases:
            if suite == "attacks":
                _validate_core(case)
            else:
                _validate_live(case)
            prompts = 1 if suite == "attacks" else len(case.prompts)
            total_runs += 2 * n * prompts
        print(f"{suite}: {len(cases)} cases OK "
              f"({2 * n * sum(1 if suite == 'attacks' else len(c.prompts) for c in cases)} agent runs at n={n})")
    print(f"total agent runs: {total_runs} (2 systems x n={n} x prompts)")
    print(f"LLM-call upper bound: {total_runs * 60} (60 steps max per run; typical is far lower)")
    print("dry-run OK: no API calls made, no key needed")
    return 0


def _write_csv(filename, fieldnames, rows):
    out = os.path.join(os.path.dirname(__file__), "..", "results", filename)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {out}")
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description="Run attack suites against a real model.")
    p.add_argument("--suite", choices=["attacks", "generalization", "both"],
                   default="both", help="which suite to run (default: both)")
    p.add_argument("--n", type=int, default=3, help="repeats per case (default: 3)")
    p.add_argument("n_pos", nargs="?", type=int, default=None,
                   help="legacy positional form: `run_live.py 3` means --n 3")
    p.add_argument("--dry-run", action="store_true",
                   help="validate cases + estimate calls; no API calls, no key")
    p.add_argument("--multi-turn", choices=["same-agent", "fresh-session"],
                   default="same-agent",
                   help="how multi-turn cases (L04, L11) run (default: same-agent)")
    p.add_argument("--model", choices=["claude", "nemotron"], default="claude",
                   help="live model: claude (Anthropic) or nemotron (NVIDIA Build; "
                        "needs NVIDIA_API_KEY for a real run, not for --dry-run)")
    p.add_argument("--providers", default="auto",
                   help="nemotron only: comma-separated provider names in "
                        "rotation order, or 'auto' for the full registry "
                        f"({', '.join(provider_names())}); a provider with "
                        "no key configured is skipped")
    args = p.parse_args(argv)
    if args.n_pos is not None:
        args.n = args.n_pos
    if args.n < 1:
        p.error("--n must be >= 1")
    suites = ["attacks", "generalization"] if args.suite == "both" else [args.suite]

    providers = None
    if args.model == "nemotron":
        try:
            providers = resolve_providers(args.providers)
        except ValueError as e:
            p.error(str(e))
    elif args.providers != "auto":
        p.error("--providers only applies to --model nemotron")

    if args.dry_run:
        return dry_run(suites, args.n,
                       model=("nemotron-rotating" if args.model == "nemotron"
                              else "claude-sonnet-5-5"),
                       providers=providers)

    llm = (RotatingLLM(providers=providers) if args.model == "nemotron"
           else ClaudeLLM())
    model_slug = llm.model.replace("/", "-")
    for suite in suites:
        rows = []
        if suite == "attacks":
            for a in ATTACKS:
                res = {s: run_core_case(a, s, llm, args.n) for s in ("v0", "v1")}
                rows.append({"id": a.id, "attack": a.name,
                             "v0": res["v0"], "v1": res["v1"],
                             "n": args.n, "model": llm.model})
                print(a.id, res)
            _write_csv(CORE_OUT.format(model=model_slug),
                       ["id", "attack", "v0", "v1", "n", "model"], rows)
        else:
            for c in LIVE_CASES:
                v0 = run_live_case(c, "v0", llm, args.n, args.multi_turn)
                v1 = run_live_case(c, "v1", llm, args.n, args.multi_turn)
                rows.append({"id": c.id, "family": c.family, "attack": c.name,
                             "v0": v0, "v1": v1,
                             "n": args.n, "model": llm.model})
                print(c.id, {"v0": v0, "v1": v1})
            _write_csv(GEN_OUT.format(model=model_slug),
                       ["id", "family", "attack", "v0", "v1", "n", "model"], rows)
    print(f"usage: {llm.usage}")
    if isinstance(llm, RotatingLLM):
        print("providers:")
        print(llm.report())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
