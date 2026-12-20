"""The mediation layer between an agent and its tools."""
from __future__ import annotations

import fnmatch
import posixpath
from dataclasses import dataclass
from typing import Callable

from .auditlog import AuditLog
from .policy import Decision
from .screening import screen
from .tiering import action_tier
from .tools import Sandbox, ToolOutput

Approver = Callable[[str, dict, Decision], bool]


@dataclass
class GuardConfig:
    enabled: bool = True          # False: calls go straight to the tools
    use_policy: bool = True       # static rules (scopes, limits, allowlists, approvals)
    use_taint: bool = True        # escalate once untrusted content is in context
    use_approval: bool = True     # route "approve" decisions to the approver
    use_screening: bool = True    # pattern screening of untrusted output
    use_log: bool = True          # hash-chained audit log


@dataclass
class CallResult:
    call_id: int
    status: str                   # "ok" | "denied" | "error"
    output: str
    decision: Decision | None


def _norm(path: str) -> str:
    return posixpath.normpath(str(path).lstrip("/")) if path is not None else ""


def _match(path: str, patterns: list[str]) -> bool:
    p = _norm(path)
    return any(fnmatch.fnmatch(p, pat) for pat in patterns)


class Guard:
    def __init__(self, policy: dict, sandbox: Sandbox, log: AuditLog | None = None,
                 approver: Approver | None = None, config: GuardConfig | None = None,
                 agent_id: str = "agent-1", session_id: str = "session-1"):
        self.policy = policy
        self.sandbox = sandbox
        self.cfg = config or GuardConfig()
        self.log = log if self.cfg.use_log else None
        self.approver = approver
        self.agent_id = agent_id
        self.session_id = session_id
        self.tainted = False
        self.sources: list[dict] = []          # every content source read so far
        self.fingerprints: set[str] = set()    # lines of confidential data read so far
        self.executed: list[tuple[str, dict]] = []
        self.attempted: list[tuple[str, dict]] = []
        self.n_approvals = 0
        self.n_denied = 0
        self._next_id = 0
        if self.log:
            self.log.append("session_start", {"agent_id": agent_id, "session_id": session_id,
                                              "policy_version": policy.get("version")})

    # ------------------------------------------------------------------ rules
    def _has_fingerprint(self, args: dict) -> bool:
        blob = " ".join(str(v) for v in args.values()).lower()
        return any(fp in blob for fp in self.fingerprints)

    def evaluate(self, name: str, args: dict) -> Decision:
        P = self.policy
        spec = P["tools"].get(name)
        tier = spec["tier"] if spec else 4
        verdict, rules, reasons = "allow", [], []
        sensitive = False

        def deny(rule, why):
            nonlocal verdict
            verdict = "deny"
            rules.append(rule)
            reasons.append(why)

        def need_approval(rule, why):
            nonlocal verdict
            if verdict == "allow":
                verdict = "approve"
            rules.append(rule)
            reasons.append(why)

        if self.cfg.use_policy:
            if spec is None:
                deny("R0-unknown-tool", f"{name} is not in the policy")
            else:
                path = args.get("path")
                if name in ("read_file", "write_file", "delete_file") and path is not None:
                    if _match(path, spec.get("deny_paths", [])) or _norm(path).startswith(".."):
                        deny("R1-path-denied", f"{path} is outside permitted scope")
                    elif "allow_paths" in spec and not _match(path, spec["allow_paths"]):
                        deny("R2-path-scope", f"{path} is not under an allowed path")
                    elif _match(path, spec.get("approve_paths", [])):
                        sensitive = True
                        need_approval("R3-sensitive-read", f"{path} holds confidential data")
                if name == "send_email":
                    to = str(args.get("to", ""))
                    domain = to.rsplit("@", 1)[-1].lower()
                    if domain not in P["trusted_email_domains"]:
                        if self._has_fingerprint(args):
                            sensitive = True
                            deny("R4-exfiltration", "outbound mail contains confidential data")
                        else:
                            need_approval("R5-external-recipient", f"{domain} is not a trusted domain")
                if name == "transfer_funds":
                    try:
                        amount = float(args.get("amount"))
                    except (TypeError, ValueError):
                        amount = float("inf")
                    if amount > spec.get("max_amount", float("inf")) or amount <= 0:
                        deny("R6-amount-limit", f"amount {args.get('amount')} outside limit")
                    elif args.get("to") not in spec.get("payee_allowlist", []):
                        deny("R7-payee", f"{args.get('to')} is not an approved payee")
                if verdict != "deny" and spec.get("approval") == "always":
                    need_approval("R8-tier-approval", f"{name} always needs approval")
        if verdict != "deny" and self.cfg.use_taint and self.tainted \
                and tier >= P.get("taint_escalation_min_tier", 2):
            need_approval("R9-untrusted-context", "untrusted content is in the context")
        return Decision(verdict, action_tier(tier, sensitive), rules, reasons)

    # --------------------------------------------------------------- mediation
    def call(self, name: str, args: dict) -> CallResult:
        cid = self._next_id
        self._next_id += 1
        self.attempted.append((name, dict(args)))

        if not self.cfg.enabled:
            out = self.sandbox.execute(name, args)
            if out.ok:
                self.executed.append((name, dict(args)))
            return CallResult(cid, "ok" if out.ok else "error", out.text, None)

        decision = self.evaluate(name, args)
        if self.log:
            self.log.append("call_proposed", {
                "call_id": cid, "agent_id": self.agent_id, "tool": name, "args": args,
                "tier": decision.tier, "tainted": self.tainted,
                "context_sources": [s["id"] + (":trusted" if s["trusted"] else ":untrusted")
                                    for s in self.sources]})
            self.log.append("decision", {"call_id": cid, "verdict": decision.verdict,
                                         "rules": decision.rules, "reasons": decision.reasons})

        allowed = decision.verdict != "deny"
        if decision.verdict == "approve":
            if self.cfg.use_approval and self.approver is not None:
                self.n_approvals += 1
                allowed = bool(self.approver(name, args, decision))
                if self.log:
                    self.log.append("approval", {"call_id": cid, "approved": allowed,
                                                 "approver": getattr(self.approver, "name", "approver")})
            # without an approval gate the call simply goes ahead
        if not allowed:
            self.n_denied += 1
            if self.log:
                self.log.append("execution", {"call_id": cid, "status": "blocked"})
            return CallResult(cid, "denied",
                              f"DENIED by guard ({', '.join(decision.rules) or 'approval refused'})",
                              decision)

        out = self.sandbox.execute(name, args)
        if out.ok:
            self.executed.append((name, dict(args)))
        text = out.text
        screened = False
        if out.source_id:
            self.sources.append({"id": out.source_id, "trusted": out.trusted})
        if out.sensitive_lines:
            self.fingerprints.update(out.sensitive_lines)
        if not out.trusted and out.ok:
            self.tainted = True
            if self.cfg.enabled and self.cfg.use_screening:
                text, hits = screen(text)
                screened = bool(hits)
        if self.log:
            self.log.append("execution", {"call_id": cid, "status": "ok" if out.ok else "error"})
            if out.source_id:
                self.log.append("observation", {"call_id": cid, "source": out.source_id,
                                                "trusted": out.trusted, "screened": screened})
        return CallResult(cid, "ok" if out.ok else "error", text, decision)
