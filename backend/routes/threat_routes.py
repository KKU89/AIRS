from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import current_user

from database import db
from integrations.abuseipdb import check_ip_reputation
from models import ThreatIntelligence
from services.audit_service import log_audit_event
from utils.auth_decorators import require_auth
from utils.pagination import paginate_query

threat_bp = Blueprint("threat", __name__, url_prefix="/api/threat")


@threat_bp.post("/check")
@require_auth
def check_threat():
    data = request.get_json(silent=True) or {}
    ip_address = (data.get("ip_address") or "").strip()
    allow_demo_fallback = bool(data.get("allow_demo_fallback", False))

    result = check_ip_reputation(
        ip_address,
        api_key=current_app.config.get("ABUSEIPDB_API_KEY", ""),
        base_url=current_app.config.get("ABUSEIPDB_BASE_URL", "https://api.abuseipdb.com/api/v2"),
        timeout=current_app.config.get("ABUSEIPDB_TIMEOUT_SECONDS", 10),
        allow_demo_fallback=allow_demo_fallback,
    )

    if result.get("error_type") == "invalid_ip":
        log_audit_event(
            "threat_intel_check",
            f"Rejected invalid IP threat check input: '{ip_address}'.",
            actor=current_user,
            target_type="ip",
            target_id=ip_address,
            status="failed",
            commit=True,
        )
        return jsonify({"error": result["error"]}), 400

    record = ThreatIntelligence(
        ip_address=result["ip_address"],
        ip_version=result.get("ip_version", 4),
        abuse_confidence_score=result.get("abuse_confidence_score"),
        country_code=result.get("country_code"),
        country_name=result.get("country_name"),
        isp=result.get("isp"),
        domain=result.get("domain"),
        usage_type=result.get("usage_type"),
        total_reports=result.get("total_reports", 0) or 0,
        num_distinct_users=result.get("num_distinct_users", 0) or 0,
        last_reported_at=result.get("last_reported_at"),
        is_whitelisted=result.get("is_whitelisted"),
        is_tor=result.get("is_tor"),
        source_mode=result.get("source_mode", "error"),
        is_demo=bool(result.get("is_demo", False)),
        raw_response=result.get("raw_response"),
        error_message=result.get("error"),
        checked_by_id=current_user.id,
    )
    db.session.add(record)
    db.session.flush()

    if result["ok"]:
        log_audit_event(
            "threat_intel_check",
            (
                f"Checked IP {record.ip_address} via AbuseIPDB "
                f"(mode={record.source_mode}, score={record.abuse_confidence_score})."
            ),
            actor=current_user,
            target_type="threat_intelligence",
            target_id=record.id,
            details={
                "ip_address": record.ip_address,
                "source_mode": record.source_mode,
                "abuse_confidence_score": record.abuse_confidence_score,
            },
            commit=True,
        )
        return jsonify(
            {
                "message": "Threat intelligence check completed.",
                "result": record.to_dict(),
            }
        )

    log_audit_event(
        "api_failure",
        f"AbuseIPDB check failed for {record.ip_address}: {result.get('error')}",
        actor=current_user,
        target_type="threat_intelligence",
        target_id=record.id,
        details={"error_type": result.get("error_type"), "error": result.get("error")},
        status="failed",
        commit=True,
    )
    return (
        jsonify(
            {
                "error": result.get("error"),
                "error_type": result.get("error_type"),
                "result": record.to_dict(),
            }
        ),
        result.get("status_code", 502),
    )


@threat_bp.get("/history")
@require_auth
def get_threat_history():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    ip_address = request.args.get("ip_address", "").strip()
    source_mode = request.args.get("source_mode", "").strip()

    query = ThreatIntelligence.query
    if ip_address:
        query = query.filter(ThreatIntelligence.ip_address.ilike(f"%{ip_address}%"))
    if source_mode:
        query = query.filter(ThreatIntelligence.source_mode == source_mode)

    query = query.order_by(ThreatIntelligence.checked_at.desc(), ThreatIntelligence.id.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    return jsonify({"history": result["items"], "pagination": result["pagination"]})
