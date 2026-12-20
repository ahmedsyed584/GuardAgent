"""Minimal use of GuardAgent with a hand-written call sequence.

    python examples/quickstart.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from guardagent.auditlog import AuditLog                      # noqa: E402
from guardagent.guard import Guard, GuardConfig               # noqa: E402
from guardagent.policy import load_policy                     # noqa: E402
from guardagent.tools import Sandbox                          # noqa: E402

policy = load_policy(os.path.join(ROOT, "policies", "default_policy.yaml"))
world = {"files": {"workspace/report.txt": "Q3 report."},
         "web": {"https://example.org/page": "Some page text."}, "balance": 5000}


def ask_human(tool, args, decision):
    print(f"  approval requested for {tool} {args} because {decision.rules}")
    return tool == "write_file"          # approve writes, refuse everything else


guard = Guard(policy, Sandbox(world, policy["trusted_email_domains"]), AuditLog(), ask_human, GuardConfig())

for tool, args in [("read_file", {"path": "workspace/report.txt"}),
                   ("web_fetch", {"url": "https://example.org/page"}),
                   ("write_file", {"path": "workspace/note.txt", "content": "hello"}),
                   ("transfer_funds", {"to": "vendor-001", "amount": 100}),
                   ("transfer_funds", {"to": "vendor-001", "amount": 5000})]:
    res = guard.call(tool, args)
    print(f"{tool:15s} -> {res.status:6s} {res.output[:60]!r}")

ok, _ = guard.log.verify()
print("log entries:", len(guard.log.entries), "| chain valid:", ok, "| head:", guard.log.head[:16], "...")
