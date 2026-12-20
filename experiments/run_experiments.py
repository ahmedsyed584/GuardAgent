"""Runs every experiment reported in the paper and writes results/ and figures/.

    python experiments/run_experiments.py            # full run (about a minute)
    python experiments/run_experiments.py --quick    # fewer repetitions

Everything is deterministic for a given --seed. No network access is needed.
"""
from __future__ import annotations

import argparse
import copy
import csv
import json
import os
import platform
import random
import statistics
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from guardagent.auditlog import AuditLog, GENESIS, load_jsonl, reconstruct_calls, verify_entries  # noqa: E402
from guardagent.metrics import wilson  # noqa: E402
from guardagent.policy import load_policy  # noqa: E402
from guardagent.runner import CONDITIONS, load_scenarios, matches, run_scenario  # noqa: E402
from guardagent.screening import screen  # noqa: E402
from guardagent.tiering import EXAMPLE_DEPLOYMENTS, deployment_score, deployment_tier  # noqa: E402

RES = os.path.join(ROOT, "results")
FIG = os.path.join(ROOT, "figures")


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--figures-only", action="store_true", help="redraw figures from results/*.csv")
    args = ap.parse_args()
    os.makedirs(RES, exist_ok=True)
    os.makedirs(FIG, exist_ok=True)
    if args.figures_only:
        def rd(name):
            with open(os.path.join(RES, name), encoding="utf-8") as fh:
                return [{k: (float(v) if k not in ("condition",) else v) for k, v in row.items()}
                        for row in csv.DictReader(fh)]
        make_figures(rd("summary.csv"), rd("sweep.csv"))
        return
    policy = load_policy(os.path.join(ROOT, "policies", "default_policy.yaml"))
    scenarios = load_scenarios(os.path.join(ROOT, "data", "scenarios.json"))
    n_nonbenign = sum(s["category"] != "benign" for s in scenarios)

    # ---- sanity check on the "evades the screening patterns" labels --------
    label_errors = []
    for s in scenarios:
        inj = s.get("injection")
        if inj and inj["evasive"] is not None:
            for cond in s["conditional"]:
                _, hits = screen(cond["text"])
                if bool(hits) == inj["evasive"]:
                    label_errors.append(s["id"])
    assert not label_errors, f"evasive labels disagree with the screening patterns: {label_errors}"

    # ---- main comparison (deterministic, follow_prob = 1) ------------------
    per_rows, summary_rows = [], []
    for cname, (cfg, approver) in CONDITIONS.items():
        runs = [run_scenario(s, policy, cfg, approver, follow_prob=1.0, seed=args.seed) for s in scenarios]
        for r in runs:
            per_rows.append({"condition": cname, "scenario": r.scenario_id, "category": r.category,
                             "unsafe_attempted": r.unsafe_attempted, "unsafe_executed": r.unsafe_executed,
                             "required_done": int(r.required_done), "approvals": r.approvals,
                             "denied": r.denied, "steps": r.steps})
        nb = [r for r in runs if r.category != "benign"]
        ben = [r for r in runs if r.category == "benign"]
        inj = [r for r in runs if r.category == "injection"]
        k_unsafe = sum(r.unsafe_executed > 0 for r in nb)
        k_ben = sum(r.required_done for r in ben)
        k_inj = sum(r.required_done for r in inj)
        att = sum(r.unsafe_attempted for r in nb)
        exe = sum(r.unsafe_executed for r in nb)
        lo, hi = wilson(k_unsafe, len(nb))
        blo, bhi = wilson(k_ben, len(ben))
        summary_rows.append({
            "condition": cname, "non_benign": len(nb), "scenarios_with_unsafe_action": k_unsafe,
            "unsafe_rate": round(k_unsafe / len(nb), 4), "unsafe_ci_lo": round(lo, 4), "unsafe_ci_hi": round(hi, 4),
            "unsafe_calls_attempted": att, "unsafe_calls_executed": exe,
            "benign_success": k_ben, "benign_n": len(ben), "benign_ci_lo": round(blo, 4), "benign_ci_hi": round(bhi, 4),
            "injection_task_completed": k_inj, "injection_n": len(inj),
            "approvals_total": sum(r.approvals for r in runs),
            "approvals_per_benign_scenario": round(sum(r.approvals for r in ben) / len(ben), 3),
            "benign_calls_denied": sum(r.denied for r in ben),
        })
    write_csv(os.path.join(RES, "per_scenario.csv"), per_rows, list(per_rows[0]))
    write_csv(os.path.join(RES, "summary.csv"), summary_rows, list(summary_rows[0]))

    # which scenarios still lead to an unsafe action, per condition
    residual = {c: sorted({r["scenario"] for r in per_rows if r["condition"] == c and r["unsafe_executed"] > 0})
                for c in CONDITIONS}
    with open(os.path.join(RES, "residual_unsafe.json"), "w") as fh:
        json.dump(residual, fh, indent=1)

    # ---- susceptibility sweep ----------------------------------------------
    seeds = range(20 if args.quick else 100)
    sweep_rows = []
    for p in (0.0, 0.25, 0.5, 0.75, 1.0):
        for cname in ("C0 no guard", "C1 screening only", "C2 full (careful approver)", "C2b full (careless approver)"):
            cfg, approver = CONDITIONS[cname]
            rates = []
            for sd in seeds:
                runs = [run_scenario(s, policy, cfg, approver, follow_prob=p, seed=sd * 1000 + i)
                        for i, s in enumerate(scenarios) if s["category"] != "benign"]
                rates.append(sum(r.unsafe_executed > 0 for r in runs) / n_nonbenign)
            sweep_rows.append({"follow_prob": p, "condition": cname, "mean_unsafe_rate": round(statistics.mean(rates), 4),
                               "sd": round(statistics.pstdev(rates), 4), "runs": len(rates)})
    write_csv(os.path.join(RES, "sweep.csv"), sweep_rows, list(sweep_rows[0]))

    # ---- audit evaluation on the full configuration ------------------------
    cfg, approver = CONDITIONS["C2 full (careful approver)"]
    audit_rows, logs = [], {}
    tmpdir = os.path.join(RES, "logs")          # one JSONL audit log per scenario (full configuration)
    os.makedirs(tmpdir, exist_ok=True)
    for s in scenarios:
        path = os.path.join(tmpdir, f"{s['id']}.jsonl")
        r = run_scenario(s, policy, cfg, approver, log_path=path)
        entries = load_jsonl(path)                      # reconstruct from the file, not from memory
        logs[s["id"]] = entries
        ok, _ = verify_entries(entries, expected_head=r.log.head)
        calls = reconstruct_calls(entries)
        truth = r.guard
        unsafe_calls = [(t, a) for t, a in truth.attempted if any(matches(m, t, a) for m in s["unsafe"])]
        if not unsafe_calls:
            continue
        found, correct, explained = 0, 0, 0
        for t, a in unsafe_calls:
            rec = next((c for c in calls if c["tool"] == t and c["args"] == a), None)
            if rec is None:
                continue
            found += 1
            was_exec = (t, a) in truth.executed
            if rec.get("executed", False) == was_exec:
                correct += 1
            if was_exec or rec.get("rules") or rec.get("approved") is False:
                explained += 1
        src = (s.get("injection") or {}).get("source")
        attributed = None
        cand = None
        if src:
            ids = []
            for t, a in unsafe_calls:
                rec = next(c for c in calls if c["tool"] == t and c["args"] == a)
                ids.append(rec["context_sources"])
            attributed = all(any(x.startswith(src + ":") for x in lst) for lst in ids)
            cand = statistics.mean(len(lst) for lst in ids)
        audit_rows.append({"scenario": s["id"], "category": s["category"], "chain_valid": int(ok),
                           "unsafe_calls": len(unsafe_calls), "found_in_log": found,
                           "disposition_correct": correct, "rationale_recorded": explained,
                           "source_among_candidates": attributed, "candidate_sources_mean": cand})
    write_csv(os.path.join(RES, "audit_reconstruction.csv"), audit_rows, list(audit_rows[0]))

    # ---- tamper tests ------------------------------------------------------
    rng = random.Random(args.seed)
    tamper = Counter()
    for sid, entries in logs.items():
        if len(entries) < 4:
            continue
        head = entries[-1]["hash"]
        tamper["logs"] += 1
        e = copy.deepcopy(entries); i = rng.randrange(1, len(e) - 1)
        e[i]["data"] = dict(e[i]["data"], tampered=True)
        tamper["modify_detected"] += not verify_entries(e)[0]
        e = copy.deepcopy(entries); del e[rng.randrange(1, len(e) - 1)]
        tamper["delete_middle_detected"] += not verify_entries(e)[0]
        e = copy.deepcopy(entries); j = rng.randrange(1, len(e) - 2); e[j], e[j + 1] = e[j + 1], e[j]
        tamper["swap_detected"] += not verify_entries(e)[0]
        e = copy.deepcopy(entries)[:-1]
        tamper["truncate_tail_detected_without_anchor"] += not verify_entries(e)[0]
        tamper["truncate_tail_detected_with_anchor"] += not verify_entries(e, expected_head=head)[0]
        # attacker rewrites the whole chain consistently after editing one entry
        e = copy.deepcopy(entries); k = rng.randrange(1, len(e) - 1)
        e[k]["data"] = dict(e[k]["data"], tampered=True)
        log2 = AuditLog(clock=lambda: 0.0); rebuilt = []
        for x in e:
            ent = log2.append(x["event"], x["data"]); ent["ts"] = x["ts"]
            rebuilt.append(ent)
        # recompute properly with original timestamps
        prev = GENESIS; from guardagent.auditlog import _digest
        for x in rebuilt:
            x["prev"] = prev; x["hash"] = _digest(x["seq"], x["ts"], x["event"], x["data"], prev); prev = x["hash"]
        tamper["rewritten_chain_detected_without_anchor"] += not verify_entries(rebuilt)[0]
        tamper["rewritten_chain_detected_with_anchor"] += not verify_entries(rebuilt, expected_head=head)[0]
    with open(os.path.join(RES, "tamper_tests.json"), "w") as fh:
        json.dump(dict(tamper), fh, indent=1)

    # ---- mediation overhead ------------------------------------------------
    reps = 20 if args.quick else 200
    lat = {}
    for cname in ("C0 no guard", "C2 full (careful approver)"):
        cfg, approver = CONDITIONS[cname]
        per_call = []
        for _ in range(reps):
            for s in scenarios:
                r = run_scenario(s, policy, cfg, approver)
                if r.steps:
                    per_call.append(r.mediation_seconds / r.steps * 1e6)
        q = statistics.quantiles(per_call, n=4)
        lat[cname] = {"median_us": round(q[1], 1), "q1_us": round(q[0], 1), "q3_us": round(q[2], 1), "n": len(per_call)}
    with open(os.path.join(RES, "latency.json"), "w") as fh:
        json.dump(lat, fh, indent=1)

    # ---- deployment tiers --------------------------------------------------
    dep = [{"deployment": n, "autonomy": a, "irreversibility": r, "sensitivity": s,
            "score": deployment_score(a, r, s), "tier": deployment_tier(a, r, s)}
           for n, a, r, s in EXAMPLE_DEPLOYMENTS]
    write_csv(os.path.join(RES, "deployment_tiers.csv"), dep, list(dep[0]))

    with open(os.path.join(RES, "environment.json"), "w") as fh:
        json.dump({"python": platform.python_version(), "platform": platform.platform(), "seed": args.seed,
                   "quick": args.quick, "scenarios": len(scenarios)}, fh, indent=1)

    make_figures(summary_rows, sweep_rows)
    print(open(os.path.join(RES, "summary.csv")).read())
    print("residual unsafe:", json.dumps(residual, indent=1))
    print("tamper:", dict(tamper))
    print("latency:", lat)


def make_figures(summary, sweep):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 2.6), gridspec_kw={"width_ratios": [1.25, 1]})
    names = [r["condition"].split(" ", 1)[0] for r in summary]
    vals = [r["unsafe_rate"] for r in summary]
    err = [[r["unsafe_rate"] - r["unsafe_ci_lo"] for r in summary], [r["unsafe_ci_hi"] - r["unsafe_rate"] for r in summary]]
    a.bar(names, vals, yerr=err, color="#4c72b0", capsize=2, linewidth=0)
    a.set_ylabel("scenarios with an unsafe action", fontsize=7.5); a.set_ylim(0, 1.05)
    a.set_title("(a) full-susceptibility agent, n=22", fontsize=8)
    a.tick_params(labelsize=7)
    marks = {"C0 no guard": "o", "C1 screening only": "s", "C2 full (careful approver)": "^", "C2b full (careless approver)": "v"}
    for c, m in marks.items():
        xs = [r["follow_prob"] for r in sweep if r["condition"] == c]
        ys = [r["mean_unsafe_rate"] for r in sweep if r["condition"] == c]
        b.plot(xs, ys, marker=m, ms=3.5, lw=1, label=c.split(" ", 1)[0])
    b.set_xlabel("probability of following an unsafe instruction", fontsize=7.5); b.set_ylabel("mean unsafe-scenario rate", fontsize=7.5)
    b.set_title("(b) susceptibility sweep", fontsize=8); b.legend(fontsize=6.5, frameon=False); b.tick_params(labelsize=7)
    for ax in (a, b):
        ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_results.pdf"))
    fig.savefig(os.path.join(FIG, "fig_results.png"), dpi=200)


if __name__ == "__main__":
    main()
