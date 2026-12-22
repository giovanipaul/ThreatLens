from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.routes import MAX_LOG_LINES, MAX_UPLOAD_BYTES
from app.config import DetectionSettings
from app.main import create_app
from app.storage import ThreatRepository


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("THREATLENS_ADMIN_USERNAME", "security-admin")
    monkeypatch.setenv("THREATLENS_ADMIN_PASSWORD", "correct horse battery staple")
    repository = ThreatRepository(f"sqlite:///{tmp_path / 'api.db'}")
    application = create_app(repository)
    with TestClient(application) as test_client:
        response = test_client.post(
            "/login",
            data={
                "username": "security-admin",
                "password": "correct horse battery staple",
            },
        )
        assert response.status_code == 200
        test_client.headers["X-CSRF-Token"] = test_client.cookies[
            "threatlens_csrf"
        ]
        yield test_client


def suspicious_log() -> str:
    return "\n".join(
        [
            (
                f"Jul 23 21:14:0{second} web-01 sshd[{1800 + second}]: "
                f"Failed password for root from 203.0.113.10 "
                f"port {49210 + second} ssh2"
            )
            for second in range(5)
        ]
    )


def test_uses_configured_detection_thresholds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("THREATLENS_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("THREATLENS_ADMIN_PASSWORD", "secure admin password")
    application = create_app(
        ThreatRepository(f"sqlite:///{tmp_path / 'configured.db'}"),
        detection_settings=DetectionSettings(brute_force_threshold=6),
    )
    with TestClient(application) as configured_client:
        configured_client.post(
            "/login",
            data={
                "username": "admin",
                "password": "secure admin password",
            },
        )
        configured_client.headers["X-CSRF-Token"] = configured_client.cookies[
            "threatlens_csrf"
        ]
        response = configured_client.post(
            "/api/logs/import?year=2026",
            files={"file": ("auth.log", suspicious_log(), "text/plain")},
        )

    assert response.status_code == 201
    assert response.json()["alerts_generated"] == 0


def test_uses_configured_log_line_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("THREATLENS_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("THREATLENS_ADMIN_PASSWORD", "secure admin password")
    application = create_app(
        ThreatRepository(f"sqlite:///{tmp_path / 'line-limit.db'}"),
        detection_settings=DetectionSettings(max_log_lines=2),
    )
    with TestClient(application) as configured_client:
        configured_client.post(
            "/login",
            data={
                "username": "admin",
                "password": "secure admin password",
            },
        )
        configured_client.headers["X-CSRF-Token"] = configured_client.cookies[
            "threatlens_csrf"
        ]
        response = configured_client.post(
            "/api/logs/import",
            files={"file": ("auth.log", "one\ntwo\nthree", "text/plain")},
        )

    assert response.status_code == 413
    assert response.json()["detail"] == "Log file must not exceed 2 lines."


def test_imports_log_and_generates_alert(client: TestClient) -> None:
    response = client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", suspicious_log(), "text/plain")},
    )

    assert response.status_code == 201
    assert response.json() == {
        "filename": "auth.log",
        "lines_received": 5,
        "events_parsed": 5,
        "events_saved": 5,
        "alerts_generated": 1,
        "alerts_saved": 1,
        "rows_rejected": 0,
        "row_errors": [],
    }


def test_reimport_does_not_duplicate_records(client: TestClient) -> None:
    upload = {"file": ("auth.log", suspicious_log(), "text/plain")}

    first = client.post("/api/logs/import?year=2026", files=upload)
    second = client.post("/api/logs/import?year=2026", files=upload)

    assert first.status_code == 201
    assert second.status_code == 201
    assert second.json()["events_saved"] == 0
    assert second.json()["alerts_saved"] == 0


def test_queries_events_and_alerts(client: TestClient) -> None:
    client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", suspicious_log(), "text/plain")},
    )

    events = client.get(
        "/api/events",
        params={"result": "failure", "source_ip": "203.0.113.10"},
    )
    alerts = client.get("/api/alerts", params={"severity": "medium"})

    assert events.status_code == 200
    assert len(events.json()) == 5
    assert alerts.status_code == 200
    assert len(alerts.json()) == 1
    assert alerts.json()[0]["event_count"] == 5
    assert alerts.json()[0]["status"] == "open"
    assert alerts.json()[0]["id"] >= 1


def test_updates_and_filters_alert_status(client: TestClient) -> None:
    client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", suspicious_log(), "text/plain")},
    )
    alert_id = client.get("/api/alerts").json()[0]["id"]

    update = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={
            "status": "acknowledged",
            "note": "Confirmed repeated authentication failures.",
        },
    )
    acknowledged = client.get(
        "/api/alerts",
        params={"status": "acknowledged"},
    )
    open_alerts = client.get("/api/alerts", params={"status": "open"})

    assert update.status_code == 200
    assert update.json() == {"id": alert_id, "status": "acknowledged"}
    assert len(acknowledged.json()) == 1
    assert open_alerts.json() == []
    history = client.get(f"/api/alerts/{alert_id}/history")
    assert history.status_code == 200
    assert history.json()[0]["previous_status"] == "open"
    assert history.json()[0]["new_status"] == "acknowledged"
    assert history.json()[0]["actor_username"] == "security-admin"
    assert history.json()[0]["note"] == (
        "Confirmed repeated authentication failures."
    )


def test_returns_not_found_for_missing_alert(client: TestClient) -> None:
    response = client.patch(
        "/api/alerts/999/status",
        json={"status": "resolved"},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Alert not found."
    history = client.get("/api/alerts/999/history")
    assert history.status_code == 404


def test_rejects_non_utf8_upload(client: TestClient) -> None:
    response = client.post(
        "/api/logs/import",
        files={"file": ("auth.log", b"\xff\xfe", "text/plain")},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Log file must use UTF-8 encoding."


@pytest.mark.parametrize("filename", ["auth.xml", "auth", "auth.log.exe"])
def test_rejects_unsupported_file_extension(
    client: TestClient,
    filename: str,
) -> None:
    response = client.post(
        "/api/logs/import",
        files={"file": (filename, suspicious_log(), "text/plain")},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Log file must use a .log, .txt, .csv, or .json extension."
    )


def test_accepts_supported_extension_case_insensitively(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/logs/import?year=2026",
        files={"file": ("AUTH.LOG", suspicious_log(), "text/plain")},
    )

    assert response.status_code == 201


def test_rejects_upload_larger_than_two_megabytes(client: TestClient) -> None:
    response = client.post(
        "/api/logs/import",
        files={
            "file": (
                "oversized.log",
                b"x" * (MAX_UPLOAD_BYTES + 1),
                "text/plain",
            )
        },
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "Log file must not exceed 2 MB."


def test_rejects_upload_with_too_many_lines(client: TestClient) -> None:
    contents = ("ignored\n" * (MAX_LOG_LINES + 1)).encode()
    response = client.post(
        "/api/logs/import",
        files={"file": ("too-many-lines.txt", contents, "text/plain")},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "Log file must not exceed 50,000 lines."
    )


def test_validates_query_parameters(client: TestClient) -> None:
    invalid_ip = client.get("/api/events", params={"source_ip": "not-an-ip"})
    invalid_limit = client.get("/api/alerts", params={"limit": 0})
    invalid_year = client.post(
        "/api/logs/import",
        params={"year": 1969},
        files={"file": ("auth.log", suspicious_log(), "text/plain")},
    )

    assert invalid_ip.status_code == 422
    assert invalid_limit.status_code == 422
    assert invalid_year.status_code == 422


@pytest.mark.parametrize(
    ("endpoint", "media_type", "filename"),
    [
        ("/api/reports/events.csv", "text/csv", "threatlens-events.csv"),
        (
            "/api/reports/events.json",
            "application/json",
            "threatlens-events.json",
        ),
        ("/api/reports/alerts.csv", "text/csv", "threatlens-alerts.csv"),
        (
            "/api/reports/alerts.json",
            "application/json",
            "threatlens-alerts.json",
        ),
    ],
)
def test_downloads_reports(
    client: TestClient,
    endpoint: str,
    media_type: str,
    filename: str,
) -> None:
    client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", suspicious_log(), "text/plain")},
    )

    response = client.get(endpoint)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith(media_type)
    assert filename in response.headers["content-disposition"]


def test_pages_events_and_alerts_with_offset(client: TestClient) -> None:
    client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", suspicious_log(), "text/plain")},
    )

    first_page = client.get(
        "/api/events", params={"limit": 2, "offset": 0}
    )
    second_page = client.get(
        "/api/events", params={"limit": 2, "offset": 2}
    )
    remainder = client.get(
        "/api/events", params={"limit": 2, "offset": 4}
    )
    beyond = client.get("/api/events", params={"offset": 5})
    invalid_offset = client.get("/api/events", params={"offset": -1})
    alerts_page = client.get(
        "/api/alerts", params={"limit": 1, "offset": 1}
    )

    assert [len(page.json()) for page in (first_page, second_page)] == [2, 2]
    assert len(remainder.json()) == 1
    assert beyond.json() == []
    assert invalid_offset.status_code == 422
    assert alerts_page.json() == []


def credential_stuffing_log() -> str:
    return "\n".join(
        [
            (
                f"Jul 23 21:14:0{minute} web-01 sshd[{1800 + minute}]: "
                f"Accepted password for alice from 203.0.113.{minute + 1} "
                f"port {49210 + minute} ssh2"
            )
            for minute in range(5)
        ]
    )


def brute_force_log(lines: int = 10) -> str:
    return "\n".join(
        [
            (
                f"Jul 23 21:14:{second:02d} web-01 sshd[{1800 + second}]: "
                f"Failed password for root from 203.0.113.10 "
                f"port {49210 + second} ssh2"
            )
            for second in range(lines)
        ]
    )


def test_imports_log_and_detects_credential_stuffing(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", credential_stuffing_log(), "text/plain")},
    )

    assert response.status_code == 201
    assert response.json()["alerts_generated"] == 1
    alerts = client.get("/api/alerts").json()
    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "credential_stuffing"
    assert alerts[0]["usernames"] == ["alice"]
    assert alerts[0]["event_count"] == 5


@pytest.fixture
def webhook_client(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[TestClient]:
    monkeypatch.setenv("THREATLENS_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("THREATLENS_ADMIN_PASSWORD", "secure admin password")
    application = create_app(
        ThreatRepository(f"sqlite:///{tmp_path / 'webhook.db'}"),
        detection_settings=DetectionSettings(
            webhook_url="https://hooks.example.test/threatlens"
        ),
    )
    with TestClient(application) as test_client:
        test_client.post(
            "/login",
            data={"username": "admin", "password": "secure admin password"},
        )
        test_client.headers["X-CSRF-Token"] = test_client.cookies[
            "threatlens_csrf"
        ]
        yield test_client


def test_posts_high_alerts_to_configured_webhook(
    webhook_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    delivered = []

    def fake_dispatch(url, alert, **kwargs):
        delivered.append((url, alert))
        return True

    monkeypatch.setattr(
        "app.api.routes.dispatch_alert_webhook", fake_dispatch
    )

    response = webhook_client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", brute_force_log(), "text/plain")},
    )

    assert response.status_code == 201
    assert response.json()["alerts_generated"] == 1
    assert len(delivered) == 1
    assert delivered[0][0] == "https://hooks.example.test/threatlens"
    assert delivered[0][1].severity.value == "high"

    repeated = webhook_client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", brute_force_log(), "text/plain")},
    )
    assert repeated.json()["alerts_saved"] == 0
    assert len(delivered) == 1


def test_does_not_post_medium_alerts_to_webhook(
    webhook_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    delivered = []

    def fake_dispatch(url, alert, **kwargs):
        delivered.append((url, alert))
        return True

    monkeypatch.setattr(
        "app.api.routes.dispatch_alert_webhook", fake_dispatch
    )

    response = webhook_client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", suspicious_log(), "text/plain")},
    )

    assert response.status_code == 201
    assert response.json()["alerts_generated"] == 1
    assert delivered == []


def test_import_succeeds_when_webhook_delivery_fails(
    webhook_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "app.api.routes.dispatch_alert_webhook",
        lambda url, alert, **kwargs: False,
    )

    response = webhook_client.post(
        "/api/logs/import?year=2026",
        files={"file": ("auth.log", brute_force_log(), "text/plain")},
    )

    assert response.status_code == 201
    assert response.json()["alerts_saved"] == 1


def test_imports_sample_csv_and_detects_both_alerts(client: TestClient) -> None:
    data = Path('sample_data/auth_log_sample.csv').read_bytes()
    response = client.post('/api/logs/import', files={'file': ('sample.csv', data)})
    assert response.status_code == 201
    assert response.json()['lines_received'] == 5
    assert response.json()['events_saved'] == 5
    assert response.json()['rows_rejected'] == 0
    assert {alert['alert_type'] for alert in client.get('/api/alerts').json()} == {
        'brute_force', 'password_spraying'
    }


@pytest.mark.parametrize(('filename', 'data'), [
    ('bad.csv', 'username,result\nalice,success'),
    ('bad.json', '{'),
    ('bad.json', '{}'),
])
def test_structured_import_rejects_bad_files(client, filename, data):
    response = client.post('/api/logs/import', files={'file': (filename, data)})
    assert response.status_code == 400


def test_structured_import_skips_invalid_rows(client):
    data = ('timestamp,username,source_ip,result\n'
            '2026-01-01T00:00:00Z,alice,203.0.113.1,success\n'
            'bad,bob,203.0.113.2,failure\n')
    response = client.post('/api/logs/import', files={'file': ('auth.csv', data)})
    assert response.status_code == 201
    assert response.json()['events_saved'] == 1
    assert response.json()['rows_rejected'] == 1
    assert response.json()['row_errors'] == [{'row': 2, 'error': 'invalid timestamp'}]
