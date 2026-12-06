"""Combine the project's Wazuh CSV exports into a consistent interim table.

This intentionally does not infer UTC from dashboard display timestamps. The
older exports have no timezone field; their displayed timestamp is preserved
as-is and the normalized UTC column remains blank.
"""

from __future__ import annotations

import csv
import re
from collections import Counter
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data" / "raw"
OUTPUT = ROOT / "data" / "interim" / "wazuh_events_normalized.csv"
SESSIONS_FILE = ROOT / "labels" / "sessions.csv"

OVERLAPS = []  # Optional (secondary, preferred, require_record) export pairs.


def known_sessions() -> dict[str, str]:
    """Read session labels so new export files can retain their own session IDs."""
    if not SESSIONS_FILE.exists():
        return {}
    with SESSIONS_FILE.open(newline="", encoding="utf-8-sig") as stream:
        return {row["session_id"]: row.get("label", "review") or "review" for row in csv.DictReader(stream)}


def session_for(source: str, sessions: dict[str, str]) -> tuple[str, str]:
    session = next((sid for sid in sessions if source.startswith(sid + "_")), "")
    return session, sessions.get(session, "review")


def local_clock_key(value: str) -> str:
    """Canonicalize displayed clock text for overlap deduplication only."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(value, "%b %d, %Y @ %H:%M:%S.%f")
        except ValueError:
            return value
    return parsed.strftime("%Y-%m-%dT%H:%M:%S.%f")


def normalize_row(row: dict[str, str], source: str, source_record: int,
                  sessions: dict[str, str]) -> dict[str, str]:
    """Map either summary or detailed export fields into the shared schema."""
    agent = row.get("agent.name") or row.get("agent_id", "")
    session_id, label = session_for(source, sessions)
    local_time = row.get("timestamp_local") or row.get("timestamp", "")
    utc_time = row.get("timestamp_utc", "")
    raw_log = row.get("full_log") or row.get("raw_log") or row.get("data.win.system.message", "")
    event_id = row.get("event_id") or row.get("data.win.system.eventID", "")
    target_user = row.get("data.win.eventdata.targetUserName", "")
    if not target_user and raw_log:
        # Windows 4625 and 4624 messages include both the local subject and
        # the account being authenticated; parse the correct section.
        if event_id == "4625" and "Account For Which Logon Failed:" in raw_log:
            account_block = raw_log.split("Account For Which Logon Failed:", 1)[1]
        elif event_id == "4624" and "New Logon:" in raw_log:
            account_block = raw_log.split("New Logon:", 1)[1]
        else:
            account_block = raw_log
        account_match = re.search(r"Account Name:\s*([^\r\n]+)", account_block)
        if account_match:
            target_user = account_match.group(1).strip()
    process_name = (
        row.get("process.name") or row.get("win.eventdata.image")
        or row.get("data.win.eventdata.processName") or row.get("process_name")
        or row.get("process", "")
    )
    if not process_name and raw_log:
        process_match = re.search(r"(?:Caller )?Process Name:\s*([^\r\n]+)", raw_log)
        if process_match:
            process_name = process_match.group(1).strip()
    return {
        "timestamp_display": local_time,
        "timestamp_utc": utc_time,
        "agent_name": agent,
        "session_id": session_id,
        "label": label,
        "event_id": event_id,
        "event_record_id": row.get("event_record_id") or row.get("data.win.system.eventRecordID", ""),
        "channel": row.get("channel") or row.get("data.win.system.channel", ""),
        "provider_name": row.get("provider_name") or row.get("data.win.system.providerName", ""),
        "rule_id": row.get("rule.id") or row.get("rule_id", ""),
        "rule_level": row.get("rule.level") or row.get("rule_level", ""),
        "rule_description": row.get("rule.description") or row.get("rule_description", ""),
        "file_path": row.get("syscheck.path") or row.get("data.path") or row.get("data.file") or row.get("file.path") or row.get("win.eventdata.targetFilename") or row.get("file_path") or row.get("path", ""),
        "process_name": process_name,
        "user_name": row.get("user.name") or row.get("win.eventdata.subjectUserName") or row.get("data.srcuser") or row.get("user_name") or row.get("user") or target_user,
        "raw_log": raw_log,
        "source_file": source,
        "source_record": str(source_record),
    }


def unmatched(secondary, preferred, require_record):
    """Subtract matching occurrences one-for-one, retaining surplus copies."""
    def identity(row):
        key = (row["session_id"], row["agent_name"], local_clock_key(row["timestamp_display"]),
               row["rule_id"], row["rule_level"], row["rule_description"].rstrip(" ."))
        if require_record:
            if not row["event_record_id"] or not row["channel"]:
                return None
            key += (row["channel"], row["event_record_id"])
        return key

    remaining = Counter(identity(row) for row in preferred)
    kept = []
    for row in secondary:
        key = identity(row)
        if key is not None and remaining[key] > 0:
            remaining[key] -= 1
        else:
            kept.append(row)
    return kept


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    sources = sorted(RAW.glob("*.csv"))
    if not sources:
        raise SystemExit(f"No CSV exports found in {RAW}")

    sessions = known_sessions()
    captures = {}
    for path in sources:
        with path.open(newline="", encoding="utf-8-sig") as stream:
            captures[path.name] = [
                normalize_row(row, path.name, ordinal, sessions)
                for ordinal, row in enumerate(csv.DictReader(stream), start=1)
            ]
    raw_count = sum(map(len, captures.values()))
    for secondary, preferred, require_record in OVERLAPS:
        if secondary in captures and preferred in captures:
            captures[secondary] = unmatched(captures[secondary], captures[preferred], require_record)

    columns = [
        "timestamp_display", "timestamp_utc", "agent_name", "session_id", "label",
        "event_id", "event_record_id", "channel", "provider_name", "rule_id",
        "rule_level", "rule_description", "file_path", "process_name", "user_name", "raw_log", "source_file", "source_record",
    ]
    rows = sorted(
        (row for capture in captures.values() for row in capture),
        key=lambda item: (item["timestamp_utc"] or item["timestamp_display"], item["agent_name"]),
    )
    with OUTPUT.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Prepared {len(rows)} events from {raw_count} rows in {len(sources)} exports. Saved to {OUTPUT.relative_to(ROOT)}")
    print("UTC values remain blank when the source export did not provide them.")


if __name__ == "__main__":
    main()
