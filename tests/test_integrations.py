from unittest.mock import MagicMock
import requests

from models import AuditLog, Notification, ThreatIntelligence


def _get_token(client, username, password):
    return client.post(
        "/api/auth/login", json={"username": username, "password": password}
    ).get_json()["access_token"]


def test_abuseipdb_live_mock_and_error_handling(app, client, analyst_user, mocker):
    token = _get_token(client, "soc_analyst", "AnalystPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Invalid IP rejected before HTTP call
    bad = client.post("/api/threat/check", headers=headers, json={"ip_address": "not-an-ip"})
    assert bad.status_code == 400

    # 2. Missing credentials without demo fallback returns 503
    missing = client.post(
        "/api/threat/check",
        headers=headers,
        json={"ip_address": "8.8.8.8", "allow_demo_fallback": False},
    )
    assert missing.status_code == 503

    # 3. Demo fallback clearly marked is_demo=True
    demo = client.post(
        "/api/threat/check",
        headers=headers,
        json={"ip_address": "185.220.101.42", "allow_demo_fallback": True},
    )
    assert demo.status_code == 200
    assert demo.get_json()["result"]["is_demo"] is True
    assert demo.get_json()["result"]["source_mode"] == "demo"

    # 4. Mocked live AbuseIPDB API success
    app.config["ABUSEIPDB_API_KEY"] = "test-abuseipdb-key-value"
    mock_resp = MagicMock()
    mock_resp.ok = True
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "ipAddress": "185.220.101.42",
            "ipVersion": 4,
            "abuseConfidenceScore": 97,
            "countryCode": "DE",
            "countryName": "Germany",
            "isp": "Tor Exit Operator",
            "domain": "tor-exit.example",
            "usageType": "Data Center/Web Hosting/Transit",
            "totalReports": 250,
            "numDistinctUsers": 45,
            "lastReportedAt": "2026-11-30T10:00:00+00:00",
            "isWhitelisted": False,
            "isTor": True,
        }
    }
    mocker.patch("integrations.abuseipdb.requests.get", return_value=mock_resp)

    live = client.post(
        "/api/threat/check", headers=headers, json={"ip_address": "185.220.101.42"}
    )
    assert live.status_code == 200
    body = live.get_json()["result"]
    assert body["is_demo"] is False
    assert body["source_mode"] == "live_api"
    assert body["abuse_confidence_score"] == 97
    assert body["country_code"] == "DE"
    assert ThreatIntelligence.query.filter_by(source_mode="live_api").count() == 1

    # 5. Timeout handling & audit logging
    mocker.patch("integrations.abuseipdb.requests.get", side_effect=requests.Timeout())
    timed_out = client.post(
        "/api/threat/check", headers=headers, json={"ip_address": "1.1.1.1"}
    )
    assert timed_out.status_code == 504
    assert timed_out.get_json()["error_type"] == "timeout"

    # 6. Rate limit 429 handling
    rate_resp = MagicMock()
    rate_resp.ok = False
    rate_resp.status_code = 429
    mocker.patch("integrations.abuseipdb.requests.get", return_value=rate_resp)
    limited = client.post(
        "/api/threat/check", headers=headers, json={"ip_address": "1.1.1.1"}
    )
    assert limited.status_code == 429
    assert AuditLog.query.filter_by(event_type="api_failure").count() >= 2


def test_telegram_mock_success_and_failure_fallback(app, client, analyst_user, mocker):
    token = _get_token(client, "soc_analyst", "AnalystPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    # Unconfigured Telegram: Critical alert still stores internal dashboard notification
    r1 = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "brute_force",
            "source_ip": "198.51.100.20",
            "attempt_count": 15,
            "description": "Critical brute force without Telegram configured",
        },
    )
    assert r1.status_code == 201
    n1 = Notification.query.order_by(Notification.id.desc()).first()
    assert n1 is not None
    assert n1.telegram_sent is False
    assert n1.telegram_status == "skipped_unconfigured"

    # Configured Telegram with mocked success
    app.config["TELEGRAM_BOT_TOKEN"] = "123456:TEST_TOKEN_SECRET"
    app.config["TELEGRAM_CHAT_ID"] = "999888777"
    ok_resp = MagicMock()
    ok_resp.ok = True
    ok_resp.status_code = 200
    ok_resp.json.return_value = {"ok": True, "result": {"message_id": 4242, "chat": {"id": 999888777}}}
    mocker.patch("integrations.telegram.requests.post", return_value=ok_resp)

    r2 = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "brute_force",
            "source_ip": "198.51.100.21",
            "attempt_count": 18,
            "description": "Critical brute force with Telegram configured",
        },
    )
    assert r2.status_code == 201
    n2 = Notification.query.order_by(Notification.id.desc()).first()
    assert n2.telegram_sent is True
    assert n2.telegram_status == "sent"
    assert n2.telegram_message_id == "4242"

    # Configured Telegram with API failure -> internal notification still saved
    mocker.patch("integrations.telegram.requests.post", side_effect=requests.Timeout())
    r3 = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "brute_force",
            "source_ip": "198.51.100.22",
            "attempt_count": 20,
            "description": "Critical brute force during Telegram timeout",
        },
    )
    assert r3.status_code == 201
    n3 = Notification.query.order_by(Notification.id.desc()).first()
    assert n3.telegram_sent is False
    assert n3.telegram_status == "failed"

    # Integration status masks secrets and exposes only AbuseIPDB & Telegram
    status = client.get("/api/integrations/status", headers=headers)
    assert status.status_code == 200
    data = status.get_json()
    assert data["allowed_external_apis"] == ["AbuseIPDB", "Telegram Bot API"]
    assert "TEST_TOKEN_SECRET" not in str(data)
