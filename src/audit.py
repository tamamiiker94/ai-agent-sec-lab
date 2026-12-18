import json
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path("logs/audit.jsonl")

def log_event(event_type: str, actor: str, status: str, details: dict) -> None:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "actor": actor,
        "status": status,
        "details": details,
    }
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
