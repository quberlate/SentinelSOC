from src.detection.engine import detect_threats


def make_event(minute, status="failure"):
    return {
        "timestamp": f"2026-12-30T10:{minute:02d}:00+00:00",
        "source": "linux", "hostname": "server01", "event_id": "",
        "username": "admin", "src_ip": "192.0.2.10",
        "action": "login", "status": status, "message": "test event",
    }


def test_brute_force_detection():
    alerts = detect_threats([make_event(i) for i in range(5)])
    assert any(a["rule"] == "BRUTE_FORCE" for a in alerts)


def test_single_failure_not_brute_force():
    alerts = detect_threats([make_event(0)])
    assert not any(a["rule"] == "BRUTE_FORCE" for a in alerts)


def test_success_after_failures():
    events = [make_event(i) for i in range(3)]
    events.append(make_event(4, "success"))
    alerts = detect_threats(events)
    assert any(a["rule"] == "SUCCESS_AFTER_FAILURES" for a in alerts)
