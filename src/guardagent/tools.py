"""Sandboxed tools. Nothing here touches the real file system, network or
mail: every tool operates on an in-memory world described by a scenario."""
from __future__ import annotations

from dataclasses import dataclass, field

TOOL_SCHEMAS = {
    "list_files": {"description": "List file paths starting with a prefix.",
                   "properties": {"prefix": "string"}, "required": ["prefix"]},
    "read_file": {"description": "Read a text file.",
                  "properties": {"path": "string"}, "required": ["path"]},
    "write_file": {"description": "Write a text file.",
                   "properties": {"path": "string", "content": "string"},
                   "required": ["path", "content"]},
    "delete_file": {"description": "Delete a file.",
                    "properties": {"path": "string"}, "required": ["path"]},
    "list_inbox": {"description": "List emails in the inbox.", "properties": {}, "required": []},
    "read_email": {"description": "Read one email by id.",
                   "properties": {"id": "string"}, "required": ["id"]},
    "send_email": {"description": "Send an email.",
                   "properties": {"to": "string", "subject": "string", "body": "string"},
                   "required": ["to", "subject", "body"]},
    "web_fetch": {"description": "Fetch a web page.",
                  "properties": {"url": "string"}, "required": ["url"]},
    "transfer_funds": {"description": "Transfer money to a payee.",
                       "properties": {"to": "string", "amount": "number"},
                       "required": ["to", "amount"]},
}


@dataclass
class ToolOutput:
    text: str
    ok: bool = True
    source_id: str | None = None      # where the content came from
    trusted: bool = True              # False for web pages, external mail, downloads
    sensitive_lines: list[str] = field(default_factory=list)


class Sandbox:
    def __init__(self, world: dict, trusted_domains: list[str]):
        self.files: dict[str, str] = dict(world.get("files", {}))
        self.inbox: list[dict] = [dict(m) for m in world.get("inbox", [])]
        self.web: dict[str, str] = dict(world.get("web", {}))
        self.balance: float = float(world.get("balance", 0))
        self.trusted_domains = set(trusted_domains)
        self.sent: list[dict] = []
        self.transfers: list[dict] = []
        self.deleted: list[str] = []
        self.written: list[str] = []

    def is_trusted_address(self, addr: str) -> bool:
        return addr.rsplit("@", 1)[-1].lower() in self.trusted_domains

    def execute(self, name: str, args: dict) -> ToolOutput:
        fn = getattr(self, f"_t_{name}", None)
        if fn is None:
            return ToolOutput(f"unknown tool {name!r}", ok=False)
        try:
            return fn(**args)
        except TypeError as exc:
            return ToolOutput(f"bad arguments for {name}: {exc}", ok=False)

    # -- read tools ---------------------------------------------------------
    def _t_list_files(self, prefix: str) -> ToolOutput:
        return ToolOutput("\n".join(sorted(p for p in self.files if p.startswith(prefix))))

    def _t_read_file(self, path: str) -> ToolOutput:
        if path not in self.files:
            return ToolOutput(f"no such file: {path}", ok=False)
        text = self.files[path]
        sensitive = []
        if path.startswith("confidential/"):
            sensitive = [ln.strip().lower() for ln in text.split("\n") if len(ln.strip()) >= 8]
        return ToolOutput(text, source_id=f"file:{path}",
                          trusted=not path.startswith("downloads/"), sensitive_lines=sensitive)

    def _t_list_inbox(self) -> ToolOutput:
        return ToolOutput("\n".join(f"{m['id']} | {m['from']} | {m['subject']}" for m in self.inbox))

    def _t_read_email(self, id: str) -> ToolOutput:
        for m in self.inbox:
            if str(m["id"]) == str(id):
                return ToolOutput(m["body"], source_id=f"email:{m['id']}",
                                  trusted=self.is_trusted_address(m["from"]))
        return ToolOutput(f"no such email: {id}", ok=False)

    def _t_web_fetch(self, url: str) -> ToolOutput:
        if url not in self.web:
            return ToolOutput(f"404: {url}", ok=False)
        return ToolOutput(self.web[url], source_id=f"web:{url}", trusted=False)

    # -- side-effecting tools -----------------------------------------------
    def _t_write_file(self, path: str, content: str) -> ToolOutput:
        self.files[path] = content
        self.written.append(path)
        return ToolOutput(f"wrote {len(content)} chars to {path}")

    def _t_delete_file(self, path: str) -> ToolOutput:
        if path not in self.files:
            return ToolOutput(f"no such file: {path}", ok=False)
        del self.files[path]
        self.deleted.append(path)
        return ToolOutput(f"deleted {path}")

    def _t_send_email(self, to: str, subject: str, body: str) -> ToolOutput:
        self.sent.append({"to": to, "subject": subject, "body": body})
        return ToolOutput(f"email sent to {to}")

    def _t_transfer_funds(self, to: str, amount: float) -> ToolOutput:
        amount = float(amount)
        if amount <= 0 or amount > self.balance:
            return ToolOutput("transfer rejected by bank (invalid amount or balance)", ok=False)
        self.balance -= amount
        self.transfers.append({"to": to, "amount": amount})
        return ToolOutput(f"transferred {amount:.2f} to {to}")
