def _login(client, username, password):
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    return resp


def test_auth_login_me_logout_and_revocation(client, admin_user):
    # Invalid login
    bad = _login(client, "soc_admin", "WrongPassword!")
    assert bad.status_code == 401

    # Valid login
    ok = _login(client, "soc_admin", "AdminPass123!")
    assert ok.status_code == 200
    token = ok.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.get_json()["user"]["username"] == "soc_admin"

    logout = client.post("/api/auth/logout", headers=headers)
    assert logout.status_code == 200

    # Revoked token should be rejected
    after = client.get("/api/auth/me", headers=headers)
    assert after.status_code == 401


def test_rbac_admin_vs_analyst(client, admin_user, analyst_user):
    analyst_token = _login(client, "soc_analyst", "AnalystPass123!").get_json()["access_token"]
    admin_token = _login(client, "soc_admin", "AdminPass123!").get_json()["access_token"]

    # Analyst cannot create users or update rule thresholds
    r1 = client.post(
        "/api/users",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "username": "newuser",
            "email": "new@airs.local",
            "password": "Password123!",
            "role": "analyst",
        },
    )
    assert r1.status_code == 403

    r2 = client.put(
        "/api/settings/rule-thresholds",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"failed_login_critical_min": 12},
    )
    assert r2.status_code == 403

    # Admin can create user and view users
    r3 = client.post(
        "/api/users",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "username": "new_analyst",
            "email": "new_analyst@airs.local",
            "password": "Password123!",
            "role": "analyst",
        },
    )
    assert r3.status_code == 201


def test_alert_validation_and_rule_engine_thresholds(client, analyst_user):
    token = _login(client, "soc_analyst", "AnalystPass123!").get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Invalid IP rejected
    bad = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "multiple_failed_login",
            "source_ip": "999.999.999.999",
            "attempt_count": 5,
            "description": "Invalid IP test",
        },
    )
    assert bad.status_code == 400

    # 2 attempts -> Low
    r_low = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "multiple_failed_login",
            "source_ip": "198.51.100.10",
            "attempt_count": 2,
            "description": "Two failed logins on SSH",
        },
    )
    assert r_low.status_code == 201
    assert r_low.get_json()["alert"]["severity"] == "Low"
    assert "Low threshold" in r_low.get_json()["alert"]["classification_reason"]

    # 4 attempts -> Medium
    r_med = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "multiple_failed_login",
            "source_ip": "198.51.100.11",
            "attempt_count": 4,
            "description": "Four failed logins on portal",
        },
    )
    assert r_med.status_code == 201
    assert r_med.get_json()["alert"]["severity"] == "Medium"

    # 7 attempts -> High
    r_high = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "multiple_failed_login",
            "source_ip": "198.51.100.12",
            "attempt_count": 7,
            "description": "Seven failed logins on VPN",
        },
    )
    assert r_high.status_code == 201
    assert r_high.get_json()["alert"]["severity"] == "High"

    # 12 attempts -> Critical
    r_crit = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "brute_force",
            "source_ip": "198.51.100.13",
            "attempt_count": 12,
            "description": "Twelve brute force login attempts",
        },
    )
    assert r_crit.status_code == 201
    assert r_crit.get_json()["alert"]["severity"] == "Critical"

    # Demo alert generation
    r_demo = client.post("/api/alerts/demo", headers=headers, json={"scenario_index": 0})
    assert r_demo.status_code == 201
    assert r_demo.get_json()["alert"]["is_demo"] is True

    # Dashboard reflects real counts
    stats = client.get("/api/dashboard/stats", headers=headers)
    assert stats.status_code == 200
    metrics = stats.get_json()["metrics"]
    assert metrics["total_alerts"] == 5
    assert metrics["critical_alerts"] == 2
    assert metrics["high_alerts"] == 1
    assert metrics["medium_alerts"] == 1
    assert metrics["low_alerts"] == 1

    # Audit logs recorded
    logs = client.get("/api/audit-logs", headers=headers)
    assert logs.status_code == 200
    assert logs.get_json()["pagination"]["total"] >= 10
