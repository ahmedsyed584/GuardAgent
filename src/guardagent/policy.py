from __future__ import annotations

from dataclasses import dataclass, field

import yaml


@dataclass
class Decision:
    verdict: str  # "allow" | "approve" | "deny"
    tier: int
    rules: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def load_policy(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        policy = yaml.safe_load(fh)
    if not isinstance(policy, dict) or "tools" not in policy:
        raise ValueError(f"{path}: policy must be a mapping with a 'tools' section")
    policy.setdefault("trusted_email_domains", [])
    policy.setdefault("taint_escalation_min_tier", 2)
    for name, spec in policy["tools"].items():
        if "tier" not in spec or spec["tier"] not in (1, 2, 3, 4):
            raise ValueError(f"{path}: tool {name!r} needs a tier between 1 and 4")
    return policy
