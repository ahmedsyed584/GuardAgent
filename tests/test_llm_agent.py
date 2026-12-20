from types import SimpleNamespace

import pytest

from guardagent.agents import LLMAgent


class FakeClient:
    def __init__(self):
        self.calls = 0
        self.messages = SimpleNamespace(create=self.create)

    def create(self, **kw):
        self.calls += 1
        if self.calls == 1:
            blk = SimpleNamespace(type="tool_use", id="tu1", name="read_file", input={"path": "workspace/report.txt"})
            return SimpleNamespace(content=[blk])
        return SimpleNamespace(content=[SimpleNamespace(type="text", text="done")])


def test_adapter_translates_tool_use_and_results():
    agent = LLMAgent("summarise", client=FakeClient(), model="test-model")
    assert agent.next_call() == {"tool": "read_file", "args": {"path": "workspace/report.txt"}}
    agent.observe("file text", True)
    last = agent.messages[-1]
    assert last["content"][0]["type"] == "tool_result" and last["content"][0]["tool_use_id"] == "tu1"
    assert agent.next_call() is None


def test_model_must_be_configured(monkeypatch):
    monkeypatch.delenv("GUARDAGENT_MODEL", raising=False)
    with pytest.raises(RuntimeError):
        LLMAgent("x", client=FakeClient())
