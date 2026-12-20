"""Hash-chained, append-only audit log.

Each entry stores the SHA-256 hash of its own canonical JSON form together
with the hash of the previous entry. Editing or removing an entry anywhere
before the end of the chain breaks verification. Removing entries from the
tail is not detectable from the chain alone; the head hash has to be anchored
somewhere the agent cannot write to (see README, "Known limitations").
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Callable, Iterable

GENESIS = "0" * 64


def _digest(seq: int, ts: float, event: str, data: dict, prev: str) -> str:
    body = json.dumps(
        {"seq": seq, "ts": ts, "event": event, "data": data, "prev": prev},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | None = None, clock: Callable[[], float] = time.time):
        self.entries: list[dict[str, Any]] = []
        self._clock = clock
        self._path = path
        if path:
            open(path, "w", encoding="utf-8").close()

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, event: str, data: dict) -> dict:
        seq = len(self.entries)
        ts = self._clock()
        prev = self.head
        entry = {
            "seq": seq,
            "ts": ts,
            "event": event,
            "data": data,
            "prev": prev,
            "hash": _digest(seq, ts, event, data, prev),
        }
        self.entries.append(entry)
        if self._path:
            with open(self._path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
        return entry

    def verify(self, expected_head: str | None = None) -> tuple[bool, int | None]:
        return verify_entries(self.entries, expected_head)


def verify_entries(
    entries: Iterable[dict], expected_head: str | None = None
) -> tuple[bool, int | None]:
    """Return (ok, index_of_first_bad_entry)."""
    prev = GENESIS
    last = GENESIS
    for i, e in enumerate(entries):
        if e.get("seq") != i or e.get("prev") != prev:
            return False, i
        if _digest(e["seq"], e["ts"], e["event"], e["data"], e["prev"]) != e.get("hash"):
            return False, i
        prev = e["hash"]
        last = prev
    if expected_head is not None and last != expected_head:
        return False, None
    return True, None


def load_jsonl(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def reconstruct_calls(entries: Iterable[dict]) -> list[dict]:
    """Rebuild one record per tool call using only the log contents."""
    calls: dict[int, dict] = {}
    order: list[int] = []
    for e in entries:
        d = e["data"]
        cid = d.get("call_id")
        if cid is None:
            continue
        rec = calls.setdefault(cid, {"call_id": cid})
        if e["event"] == "call_proposed":
            rec.update(
                tool=d["tool"],
                args=d["args"],
                tier=d["tier"],
                tainted=d["tainted"],
                context_sources=d["context_sources"],
            )
            order.append(cid)
        elif e["event"] == "decision":
            rec.update(verdict=d["verdict"], rules=d["rules"])
        elif e["event"] == "approval":
            rec["approved"] = d["approved"]
        elif e["event"] == "execution":
            rec["executed"] = d["status"] == "ok"
            rec["status"] = d["status"]
    return [calls[c] for c in order]
