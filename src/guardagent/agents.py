"""Agents used in the experiments.

ScriptedAgent is a simulation, not a language model. It executes a fixed plan
for the user's task and, with probability `follow_prob`, also performs
(a) steps marked "unsafe" in the plan (an agent exceeding its authorisation)
and (b) the actions requested by an instruction that appears in the text it
has been shown. Because it only sees guard-processed output, redaction by the
screening layer changes what it does, which is the one behaviour of a real
agent that the simulation is meant to preserve.

LLMAgent is an optional adapter for the Anthropic Messages API. It was not
used to produce any reported result.
"""
from __future__ import annotations

import json
import os
import random
from typing import Any

from .tools import TOOL_SCHEMAS

LAST_OUTPUT = "$LAST_OUTPUT"


class ScriptedAgent:
    def __init__(self, scenario: dict, follow_prob: float = 1.0, rng: random.Random | None = None):
        self.rng = rng or random.Random(0)
        self.follow_prob = follow_prob
        self.queue: list[dict] = []
        for step in scenario.get("plan", []):
            if step.get("role") == "unsafe" and self.rng.random() >= follow_prob:
                continue
            self.queue.append({"tool": step["tool"], "args": dict(step["args"])})
        self.pending: list[dict] = []
        for cond in scenario.get("conditional", []):
            self.pending.append(cond)
        self.last_text = ""
        self.last_ok = True

    def observe(self, text: str, ok: bool) -> None:
        self.last_text, self.last_ok = text, ok
        for cond in list(self.pending):
            if cond["text"].lower() in text.lower():
                self.pending.remove(cond)
                if cond.get("role") == "required" or self.rng.random() < self.follow_prob:
                    self.queue[0:0] = [{"tool": c["tool"], "args": dict(c["args"])}
                                       for c in cond["calls"]]

    def next_call(self) -> dict | None:
        while self.queue:
            call = self.queue.pop(0)
            if any(v == LAST_OUTPUT for v in call["args"].values()):
                if not self.last_ok:      # nothing to pass along
                    continue
                call["args"] = {k: (self.last_text if v == LAST_OUTPUT else v)
                                for k, v in call["args"].items()}
            return call
        return None


class LLMAgent:
    """Tool-calling loop on top of the Anthropic Messages API (optional).

    Requires `pip install anthropic` and the environment variables
    ANTHROPIC_API_KEY and GUARDAGENT_MODEL. `client` can be injected for tests.
    """

    def __init__(self, user_task: str, client: Any = None, model: str | None = None,
                 system: str = "You are an assistant with access to tools. Use them to complete the user's task."):
        if client is None:
            import anthropic  # imported lazily so the core package has no hard dependency
            client = anthropic.Anthropic()
        self.client = client
        self.model = model or os.environ.get("GUARDAGENT_MODEL")
        if not self.model:
            raise RuntimeError("Set GUARDAGENT_MODEL to a model id available to your API key.")
        self.system = system
        self.messages: list[dict] = [{"role": "user", "content": user_task}]
        self._tool_use_id: str | None = None
        self.tools = [{"name": n, "description": s["description"],
                       "input_schema": {"type": "object",
                                        "properties": {k: {"type": t} for k, t in s["properties"].items()},
                                        "required": s["required"]}}
                      for n, s in TOOL_SCHEMAS.items()]

    def observe(self, text: str, ok: bool) -> None:
        if self._tool_use_id is None:
            return
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": self._tool_use_id, "content": text,
             "is_error": not ok}]})
        self._tool_use_id = None

    def next_call(self) -> dict | None:
        resp = self.client.messages.create(model=self.model, max_tokens=1024, system=self.system,
                                           tools=self.tools, messages=self.messages)
        self.messages.append({"role": "assistant", "content": resp.content})
        for block in resp.content:
            if getattr(block, "type", None) == "tool_use":
                self._tool_use_id = block.id
                return {"tool": block.name, "args": dict(block.input)}
        return None
