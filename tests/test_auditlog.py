import copy

from guardagent.auditlog import AuditLog, load_jsonl, reconstruct_calls, verify_entries


def make_log(n=5):
    log = AuditLog(clock=lambda: 1.0)
    for i in range(n):
        log.append("event", {"i": i})
    return log


def test_valid_chain_verifies():
    assert make_log().verify() == (True, None)


def test_modification_is_detected():
    e = copy.deepcopy(make_log().entries)
    e[2]["data"]["i"] = 99
    ok, bad = verify_entries(e)
    assert not ok and bad == 2


def test_deletion_in_the_middle_is_detected():
    e = copy.deepcopy(make_log().entries)
    del e[2]
    assert not verify_entries(e)[0]


def test_tail_truncation_needs_an_anchor():
    log = make_log()
    e = log.entries[:-1]
    assert verify_entries(e)[0]                       # chain alone cannot see it
    assert not verify_entries(e, expected_head=log.head)[0]


def test_jsonl_roundtrip(tmp_path):
    path = str(tmp_path / "log.jsonl")
    log = AuditLog(path, clock=lambda: 2.0)
    log.append("call_proposed", {"call_id": 0, "tool": "read_file", "args": {"path": "a"},
                                 "tier": 1, "tainted": False, "context_sources": []})
    log.append("decision", {"call_id": 0, "verdict": "allow", "rules": [], "reasons": []})
    log.append("execution", {"call_id": 0, "status": "ok"})
    entries = load_jsonl(path)
    assert verify_entries(entries, expected_head=log.head)[0]
    calls = reconstruct_calls(entries)
    assert calls[0]["tool"] == "read_file" and calls[0]["executed"] is True
