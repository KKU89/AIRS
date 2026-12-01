from models import BlockedIP, Host, Incident, ResponseAction


def _get_token(client, username, password):
    return client.post(
        "/api/auth/login", json={"username": username, "password": password}
    ).get_json()["access_token"]


def test_incident_creation_and_deduplication(client, analyst_user):
    token = _get_token(client, "soc_analyst", "AnalystPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    # Low alert should NOT create an incident
    r_low = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "multiple_failed_login",
            "source_ip": "198.51.100.30",
            "attempt_count": 2,
            "description": "Low severity test",
        },
    )
    assert r_low.status_code == 201
    assert r_low.get_json()["incident"] is None
    assert Incident.query.count() == 0

    # High alert creates an incident and queues a pending block_ip response
    r_high = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "brute_force",
            "source_ip": "198.51.100.31",
            "attempt_count": 7,
            "description": "High brute force alert",
        },
    )
    assert r_high.status_code == 201
    inc1 = r_high.get_json()["incident"]
    assert inc1 is not None
    assert inc1["severity"] == "High"
    assert Incident.query.count() == 1
    assert ResponseAction.query.filter_by(status="Pending").count() == 1

    # Second Critical alert from same source_ip + alert_type reuses active incident (prevents duplicate)
    r_crit = client.post(
        "/api/alerts",
        headers=headers,
        json={
            "alert_type": "brute_force",
            "source_ip": "198.51.100.31",
            "attempt_count": 15,
            "description": "Escalated brute force from same source IP",
        },
    )
    assert r_crit.status_code == 201
    inc2 = r_crit.get_json()["incident"]
    assert inc2["id"] == inc1["id"]
    assert inc2["severity"] == "Critical"
    assert Incident.query.count() == 1


def test_response_approval_simulation_verification_and_rollback(client, admin_user, analyst_user):
    analyst_token = _get_token(client, "soc_analyst", "AnalystPass123!")
    admin_token = _get_token(client, "soc_admin", "AdminPass123!")
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Trigger High alert -> creates Pending block_ip action
    r_alert = client.post(
        "/api/alerts",
        headers=analyst_headers,
        json={
            "alert_type": "brute_force",
            "source_ip": "203.0.113.88",
            "attempt_count": 11,
            "description": "Critical SSH brute force",
        },
    )
    action_id = r_alert.get_json()["response_actions"][0]["id"]

    # Analyst cannot approve or execute
    assert client.post(f"/api/responses/{action_id}/approve", headers=analyst_headers).status_code == 403
    assert client.post(f"/api/responses/{action_id}/execute", headers=analyst_headers).status_code == 403

    # Admin cannot execute before approving
    assert client.post(f"/api/responses/{action_id}/execute", headers=admin_headers).status_code == 400

    # Admin approves
    app_resp = client.post(f"/api/responses/{action_id}/approve", headers=admin_headers)
    assert app_resp.status_code == 200
    assert app_resp.get_json()["response"]["status"] == "Approved"

    # Admin executes simulation
    exec_resp = client.post(f"/api/responses/{action_id}/execute", headers=admin_headers)
    assert exec_resp.status_code == 200
    exec_data = exec_resp.get_json()["response"]
    assert exec_data["status"] == "Successful"
    assert exec_data["is_simulated"] is True

    blocked = BlockedIP.query.filter_by(ip_address="203.0.113.88").first()
    assert blocked is not None
    assert blocked.is_active is True
    assert blocked.mode == "simulation"

    # Admin rolls back
    rb_resp = client.post(
        f"/api/responses/{action_id}/rollback",
        headers=admin_headers,
        json={"reason": "False positive confirmed"},
    )
    assert rb_resp.status_code == 200
    assert rb_resp.get_json()["response"]["status"] == "Rolled Back"
    blocked = BlockedIP.query.filter_by(ip_address="203.0.113.88").first()
    assert blocked.is_active is False


def test_host_isolation_simulation_and_real_mode_safety(app, client, admin_user, analyst_user):
    analyst_token = _get_token(client, "soc_analyst", "AnalystPass123!")
    admin_token = _get_token(client, "soc_admin", "AdminPass123!")
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Analyst submits manual host isolation request
    req = client.post(
        "/api/responses",
        headers=analyst_headers,
        json={
            "action_type": "isolate_host",
            "target": "FIN-WS-04",
            "reason": "Suspected endpoint malware beacon",
        },
    )
    assert req.status_code == 201
    action_id = req.get_json()["response"]["id"]

    # Approve and execute simulation
    assert client.post(f"/api/responses/{action_id}/approve", headers=admin_headers).status_code == 200
    assert client.post(f"/api/responses/{action_id}/execute", headers=admin_headers).status_code == 200

    host = Host.query.filter_by(host_identifier="FIN-WS-04").first()
    assert host.isolation_status == "isolated"
    assert host.isolation_mode == "simulation"

    # Rollback restores host
    assert client.post(f"/api/responses/{action_id}/rollback", headers=admin_headers).status_code == 200
    host = Host.query.filter_by(host_identifier="FIN-WS-04").first()
    assert host.isolation_status == "normal"

    # Safety check: real mode without ALLOW_REAL_RESPONSE=True must fail cleanly
    app.config["RESPONSE_MODE"] = "real"
    app.config["ALLOW_REAL_RESPONSE"] = False
    req2 = client.post(
        "/api/responses",
        headers=analyst_headers,
        json={"action_type": "block_ip", "target": "203.0.113.99", "reason": "Safety test"},
    )
    act2_id = req2.get_json()["response"]["id"]
    client.post(f"/api/responses/{act2_id}/approve", headers=admin_headers)
    exec2 = client.post(f"/api/responses/{act2_id}/execute", headers=admin_headers)
    assert exec2.status_code == 400
    assert exec2.get_json()["response"]["status"] == "Failed"
