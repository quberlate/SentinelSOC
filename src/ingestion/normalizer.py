import json
import re
from datetime import datetime, timezone
import pandas as pd


def normalize_event(event, source="unknown"):
    def pick(*keys):
        for key in keys:
            value = event.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
        return ""

    event_id = pick("event_id", "EventID", "eventid")
    action = pick("action", "event_type", "Action")
    status = pick("status", "result", "Status")

    if source == "windows":
        mapping = {
            "4624": ("login", "success"),
            "4625": ("login", "failure"),
            "4672": ("privilege", "success"),
        }
        if event_id in mapping:
            action, status = mapping[event_id]

    timestamp = pick("timestamp", "time", "TimeCreated", "@timestamp")
    if timestamp:
        try:
            timestamp = pd.to_datetime(timestamp, utc=True).isoformat()
        except Exception:
            timestamp = datetime.now(timezone.utc).isoformat()
    else:
        timestamp = datetime.now(timezone.utc).isoformat()

    return {
        "timestamp": timestamp,
        "source": source,
        "hostname": pick("hostname", "computer", "Computer"),
        "event_id": event_id,
        "username": pick(
            "username", "user", "TargetUserName", "SubjectUserName"
        ),
        "src_ip": pick(
            "src_ip", "source_ip", "ip", "IpAddress",
            "SourceNetworkAddress"
        ),
        "action": action or "other",
        "status": status or "unknown",
        "message": pick("message", "Message", "description", "raw"),
    }


def normalize_csv(content, source="csv"):
    df = pd.read_csv(content).fillna("")
    return [normalize_event(row, source) for row in df.to_dict(orient="records")]


def normalize_json(content, source="json"):
    data = json.load(content)
    if isinstance(data, dict):
        data = data.get("events", [data])
    if not isinstance(data, list):
        raise ValueError("JSON must contain an event or an events list.")
    return [
        normalize_event(item, source)
        for item in data if isinstance(item, dict)
    ]


def normalize_linux(content):
    patterns = [
        ("failure", re.compile(
            r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)"
        )),
        ("success", re.compile(r"Accepted \S+ for (\S+) from ([\d.]+)")),
    ]
    events = []
    current_year = datetime.now(timezone.utc).year

    for line in content:
        line = line.strip()
        timestamp = ""
        try:
            parsed = datetime.strptime(line[:15], "%b %d %H:%M:%S")
            timestamp = parsed.replace(
                year=current_year, tzinfo=timezone.utc
            ).isoformat()
        except ValueError:
            pass

        event = {
            "timestamp": timestamp,
            "source": "linux",
            "hostname": "",
            "event_id": "",
            "username": "",
            "src_ip": "",
            "action": "other",
            "status": "unknown",
            "message": line,
        }
        parts = line.split()
        if len(parts) > 3:
            event["hostname"] = parts[3]

        for status, pattern in patterns:
            match = pattern.search(line)
            if match:
                event.update({
                    "action": "login",
                    "status": status,
                    "username": match.group(1),
                    "src_ip": match.group(2),
                })
                break

        if "sudo:" in line and "COMMAND=" in line:
            event.update({"action": "privilege", "status": "success"})

        events.append(normalize_event(event, "linux"))

    return events


def normalize_windows_evtx(path):
    import xml.etree.ElementTree as ET
    from Evtx.Evtx import Evtx

    events = []
    with Evtx(str(path)) as log:
        for record in log.records():
            try:
                root = ET.fromstring(record.xml())
                values = {}
                for node in root.iter():
                    tag = node.tag.split("}")[-1]
                    if tag == "EventID":
                        values["event_id"] = node.text or ""
                    elif tag == "Computer":
                        values["hostname"] = node.text or ""
                    elif tag == "TimeCreated":
                        values["timestamp"] = node.attrib.get("SystemTime", "")
                    elif tag == "Data":
                        values[node.attrib.get("Name", "")] = node.text or ""

                values["username"] = values.get("TargetUserName", "")
                values["src_ip"] = values.get("IpAddress", "")
                values["message"] = f"Windows Event ID {values.get('event_id', '')}"
                events.append(normalize_event(values, "windows"))
            except Exception:
                continue
    return events
