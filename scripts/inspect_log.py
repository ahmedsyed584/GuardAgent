"""Verify a GuardAgent audit log and print one line per tool call.

    python scripts/inspect_log.py results/logs/I04.jsonl [--head <hash>]

Pass --head with a hash recorded somewhere the agent cannot write to if you
also want to detect truncation or a fully rewritten chain.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from guardagent.auditlog import load_jsonl, reconstruct_calls, verify_entries  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--head", default=None, help="expected hash of the last entry")
    a = ap.parse_args()
    entries = load_jsonl(a.log)
    ok, bad = verify_entries(entries, a.head)
    print(f"{len(entries)} entries; chain {'VALID' if ok else 'BROKEN'}"
          + ("" if ok or bad is None else f" at entry {bad}"))
    print(f"head: {entries[-1]['hash'] if entries else '-'}")
    for c in reconstruct_calls(entries):
        outcome = "executed" if c.get("executed") else "blocked"
        approval = {True: "approved", False: "refused"}.get(c.get("approved"), "-")
        print(f"#{c['call_id']:<2} tier {c['tier']} {c['tool']:<15} {c.get('verdict','?'):<8} "
              f"rules={','.join(c.get('rules', [])) or '-':<28} approval={approval:<8} {outcome:<9} "
              f"tainted={c['tainted']}")
        print(f"     args: {str(c['args'])[:110]}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
