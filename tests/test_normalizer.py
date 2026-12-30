from src.ingestion.normalizer import normalize_event


def test_windows_failed_login():
    event = normalize_event({
        "event_id": "4625", "username": "admin",
        "src_ip": "192.0.2.10",
        "timestamp": "2026-12-30T10:00:00Z",
    }, "windows")
    assert event["action"] == "login"
    assert event["status"] == "failure"


def test_windows_successful_login():
    event = normalize_event({"event_id": "4624", "username": "admin"}, "windows")
    assert event["status"] == "success"
