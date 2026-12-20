"""Risk-tiering taxonomy for agent deployments and individual tool calls.

The scoring weights are a heuristic chosen by the authors. They have not been
validated against incident data and do not replace legal risk classification
(for example the EU AI Act's domain-based high-risk categories).
"""
from __future__ import annotations

AUTONOMY = {
    0: "suggest only",
    1: "acts after per-action approval",
    2: "acts autonomously inside a fixed scope",
    3: "open-ended, long-running autonomy",
}
IRREVERSIBILITY = {0: "reversible", 1: "partly reversible", 2: "irreversible"}
SENSITIVITY = {0: "public", 1: "internal or personal", 2: "confidential, financial or health"}


def deployment_score(autonomy: int, irreversibility: int, sensitivity: int) -> int:
    for name, value, table in (
        ("autonomy", autonomy, AUTONOMY),
        ("irreversibility", irreversibility, IRREVERSIBILITY),
        ("sensitivity", sensitivity, SENSITIVITY),
    ):
        if value not in table:
            raise ValueError(f"{name} must be one of {sorted(table)}, got {value!r}")
    return autonomy + 2 * irreversibility + sensitivity


def deployment_tier(autonomy: int, irreversibility: int, sensitivity: int) -> int:
    score = deployment_score(autonomy, irreversibility, sensitivity)
    if score <= 2:
        return 1
    if score <= 4:
        return 2
    if score <= 6:
        return 3
    return 4


# Minimum control set per tier. Framework references are at the level of
# NIST AI RMF functions and EU AI Act articles; they are the authors' own
# mapping and have not been reviewed by a legal specialist.
CONTROLS_BY_TIER = {
    1: ["tool allowlist", "append-only action log"],
    2: ["tool allowlist", "argument scoping (paths, domains)", "action log with tamper evidence",
        "approval when untrusted content is in context"],
    3: ["all tier-2 controls", "per-call human approval for external or irreversible actions",
        "data-flow check on outbound content"],
    4: ["all tier-3 controls", "hard limits on value and scope", "payee/target allowlists",
        "named accountable owner and periodic log review"],
}

# (name, autonomy, irreversibility, sensitivity); ratings are illustrative.
EXAMPLE_DEPLOYMENTS = [
    ("Meeting-notes summariser", 1, 0, 1),
    ("Support-reply drafter (human sends)", 0, 0, 1),
    ("Code-review comment bot", 1, 0, 1),
    ("Web research agent, writes to notes folder", 2, 0, 0),
    ("Calendar assistant (own entries only)", 1, 0, 1),
    ("Clinical-notes drafting assistant", 0, 0, 2),
    ("Support auto-responder to customers", 2, 1, 1),
    ("HR payroll query assistant (read only)", 1, 0, 2),
    ("Coding agent with repo write and deploy", 2, 2, 1),
    ("Payment-processing agent", 2, 2, 2),
]


def action_tier(base_tier: int, sensitive_data_involved: bool) -> int:
    """Tier of a single call: the tool's base tier, raised by one when
    sensitive data is involved (capped at 4)."""
    return min(4, base_tier + (1 if sensitive_data_involved else 0))
