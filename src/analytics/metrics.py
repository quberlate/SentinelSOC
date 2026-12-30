from collections import Counter


def calculate_metrics(events, alerts):
    counts = Counter(a.get("severity", "UNKNOWN") for a in alerts)
    return {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "critical": counts["CRITICAL"],
        "high": counts["HIGH"],
        "medium": counts["MEDIUM"],
        "low": counts["LOW"],
        "sources": dict(Counter(e.get("source", "unknown") for e in events)),
    }
