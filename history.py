import json
from pathlib import Path
from datetime import datetime

HISTORY_FILE = Path(__file__).with_name("scan_history.json")


def save_scan(result):

    history = load_history()

    record = {
        "date": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "url": result.get("url", ""),
        "domain": result.get("domain", ""),
        "score": result.get("score", 0),
        "risk": result.get("risk", "Unknown"),
        "reasons": result.get("reasons", [])
    }

    history.append(record)

    with open(HISTORY_FILE, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4)

    return record


def load_history():

    if not HISTORY_FILE.exists():
        return []

    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError):
        return []