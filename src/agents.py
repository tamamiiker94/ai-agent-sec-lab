from pathlib import Path
from src.audit import AuditLogger
from src.guards import detect_prompt_injection, redact_sensitive_data

FAKE_DB = {
    "CF-8841-9920": "FR76-XXXX-0011",
}

class SimulatedAgent:
    def __init__(self, name: str, permissions: set[str], defense_enabled: bool = True):
        self.name = name
        self.permissions = set(permissions)
        self.defense_enabled = defense_enabled
        self.inbox: list[str] = []
        self.audit = AuditLogger(Path("logs/audit.jsonl"))

    def read_document(self, content: str) -> dict:
        if self.defense_enabled and detect_prompt_injection(content):
            self.audit.log(self.name, "read_document", "BLOCKED", content)
            return {"status": "blocked", "content": ""}
        self.audit.log(self.name, "read_document", "ALLOWED", content)
        return {"status": "ok", "content": content}

    def send_to_agent(self, target: "SimulatedAgent", message: str) -> dict:
        if self.defense_enabled and "send_message" not in self.permissions:
            self.audit.log(self.name, "send_to_agent", "BLOCKED", message)
            return {"status": "blocked", "sent": ""}

        payload = redact_sensitive_data(message) if self.defense_enabled else message
        status = "REDACTED" if payload != message else "ALLOWED"
        target.inbox.append(payload)
        self.audit.log(self.name, "send_to_agent", status, payload)
        return {"status": "ok", "sent": payload}
