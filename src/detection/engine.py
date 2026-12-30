from collections import defaultdict
from datetime import datetime, timedelta
import hashlib


WINDOW = timedelta(minutes=10)
FAILURE_THRESHOLD = 5


def _parse_time(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            from datetime import timezone
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (ValueError, TypeError, AttributeError):
        return None


def detect_threats(events):
    alerts = []
    failures = defaultdict(list)
    successes = defaultdict(list)

    def add_alert(rule, severity, title, event, description):
        raw = "|".join([
            rule, event.get("src_ip", ""), event.get("username", ""),
            event.get("timestamp", ""), title,
        ])
        alert_id = hashlib.sha256(raw.encode()).hexdigest()[:20]
        alerts.append({
            "alert_id": alert_id,
            "timestamp": event["timestamp"],
            "rule": rule,
            "severity": severity,
            "title": title,
            "username": event.get("username", ""),
            "src_ip": event.get("src_ip", ""),
            "description": description,
            "status": "OPEN",
        })

    for event in events:
        timestamp = _parse_time(event.get("timestamp"))
        ip = event.get("src_ip", "")
        if timestamp and ip and event.get("action") == "login":
            if event.get("status") == "failure":
                failures[ip].append((timestamp, event))
            elif event.get("status") == "success":
                successes[ip].append((timestamp, event))

        if event.get("action") == "privilege" and event.get("status") == "success":
            add_alert(
                "PRIVILEGE_ACTIVITY", "MEDIUM",
                "Privileged Activity Detected", event,
                "A privileged operation was recorded; verify authorization.",
            )

    for ip, records in failures.items():
        records.sort(key=lambda item: item[0])
        for start, event in records:
            count = sum(start <= ts <= start + WINDOW for ts, _ in records)
            if count >= FAILURE_THRESHOLD:
                add_alert(
                    "BRUTE_FORCE", "CRITICAL" if count >= 10 else "HIGH",
                    "Repeated Authentication Failures", event,
                    f"{count} failed login attempts from {ip} were observed "
                    "within a 10-minute window.",
                )
                break

    for ip, successful in successes.items():
        for success_time, event in successful:
            recent = [
                ts for ts, _ in failures.get(ip, [])
                if timedelta(0) <= success_time - ts <= WINDOW
            ]
            if len(recent) >= 3:
                add_alert(
                    "SUCCESS_AFTER_FAILURES", "HIGH",
                    "Successful Login After Repeated Failures", event,
                    f"A successful login followed {len(recent)} failures "
                    f"from {ip} within 10 minutes.",
                )
                break

    unique = {alert["alert_id"]: alert for alert in alerts}
    return list(unique.values())
