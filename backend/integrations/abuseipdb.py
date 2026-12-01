from datetime import datetime, timezone
import hashlib

import requests

from utils.validators import is_public_ip, validate_ip_address

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _build_demo_reputation(ip_address: str, ip_version: int) -> dict:
    """
    Deterministic demo response when explicitly requested or when no AbuseIPDB key
    is available and demo fallback is enabled. Clearly marked is_demo=True.
    """
    digest = int(hashlib.sha256(ip_address.encode("utf-8")).hexdigest()[:8], 16)
    if not is_public_ip(ip_address):
        score = 0
        reports = 0
        usage = "Reserved / Private Network"
        isp = "Internal / RFC1918"
        country_code = "XX"
        country_name = "Private Network"
    else:
        known_malicious = {
            "185.220.101.42": (96, "DE", "Germany", "Tor Exit Node Operator", "Data Center/Web Hosting/Transit", 412),
            "45.155.205.91": (88, "RU", "Russia", "HostSailor Ltd.", "Data Center/Web Hosting/Transit", 185),
            "91.240.118.172": (79, "NL", "Netherlands", "M247 Europe", "Data Center/Web Hosting/Transit", 94),
        }
        if ip_address in known_malicious:
            score, country_code, country_name, isp, usage, reports = known_malicious[ip_address]
        else:
            score = digest % 95
            reports = (digest % 60) if score > 25 else 0
            country_code, country_name = ("US", "United States") if digest % 2 == 0 else ("NL", "Netherlands")
            isp = "Demo ISP / Transit Provider"
            usage = "Data Center/Web Hosting/Transit"

    return {
        "ok": True,
        "source_mode": "demo",
        "is_demo": True,
        "ip_address": ip_address,
        "ip_version": ip_version,
        "abuse_confidence_score": score,
        "country_code": country_code,
        "country_name": country_name,
        "isp": isp,
        "domain": "demo.example.net",
        "usage_type": usage,
        "total_reports": reports,
        "num_distinct_users": max(1, reports // 3) if reports else 0,
        "last_reported_at": datetime.now(timezone.utc) if reports else None,
        "is_whitelisted": False,
        "is_tor": ip_address == "185.220.101.42",
        "raw_response": {"demo": True, "ipAddress": ip_address, "abuseConfidenceScore": score},
        "error": None,
        "status_code": 200,
    }


def check_ip_reputation(
    ip_address: str,
    *,
    api_key: str,
    base_url: str = "https://api.abuseipdb.com/api/v2",
    timeout: int = 10,
    allow_demo_fallback: bool = False,
) -> dict:
    """
    Query AbuseIPDB /check endpoint for IPv4/IPv6 reputation.
    Handles invalid IPs, missing credentials, timeouts, rate limits, and API errors.
    """
    valid, normalized_ip, ip_version = validate_ip_address(ip_address)
    if not valid or not normalized_ip or ip_version is None:
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": str(ip_address or ""),
            "ip_version": 4,
            "error": "Invalid IPv4 or IPv6 address.",
            "error_type": "invalid_ip",
            "status_code": 400,
        }

    if not api_key:
        if allow_demo_fallback:
            return _build_demo_reputation(normalized_ip, ip_version)
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": normalized_ip,
            "ip_version": ip_version,
            "error": "ABUSEIPDB_API_KEY is not configured.",
            "error_type": "missing_credentials",
            "status_code": 503,
        }

    endpoint = f"{base_url.rstrip('/')}/check"
    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": normalized_ip,
        "maxAgeInDays": "90",
        "verbose": "true",
    }

    try:
        resp = requests.get(endpoint, headers=headers, params=params, timeout=timeout)
    except requests.Timeout:
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": normalized_ip,
            "ip_version": ip_version,
            "error": f"AbuseIPDB request timed out after {timeout}s.",
            "error_type": "timeout",
            "status_code": 504,
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": normalized_ip,
            "ip_version": ip_version,
            "error": f"AbuseIPDB connection error: {exc}",
            "error_type": "network_error",
            "status_code": 502,
        }

    if resp.status_code == 429:
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": normalized_ip,
            "ip_version": ip_version,
            "error": "AbuseIPDB API rate limit exceeded (HTTP 429).",
            "error_type": "rate_limit",
            "status_code": 429,
        }

    if resp.status_code in (401, 403):
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": normalized_ip,
            "ip_version": ip_version,
            "error": "AbuseIPDB authentication failed: invalid API key.",
            "error_type": "auth_error",
            "status_code": 502,
        }

    if not resp.ok:
        detail = ""
        try:
            err_json = resp.json()
            errors = err_json.get("errors") or []
            if errors and isinstance(errors, list):
                detail = errors[0].get("detail", "")
        except ValueError:
            detail = resp.text[:200]
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": normalized_ip,
            "ip_version": ip_version,
            "error": f"AbuseIPDB returned HTTP {resp.status_code}: {detail}".strip(),
            "error_type": "api_error",
            "status_code": 502,
        }

    try:
        payload = resp.json()
        data = payload.get("data") or {}
    except ValueError:
        return {
            "ok": False,
            "source_mode": "error",
            "is_demo": False,
            "ip_address": normalized_ip,
            "ip_version": ip_version,
            "error": "AbuseIPDB returned invalid JSON.",
            "error_type": "invalid_response",
            "status_code": 502,
        }

    return {
        "ok": True,
        "source_mode": "live_api",
        "is_demo": False,
        "ip_address": data.get("ipAddress", normalized_ip),
        "ip_version": data.get("ipVersion", ip_version),
        "abuse_confidence_score": int(data.get("abuseConfidenceScore", 0)),
        "country_code": data.get("countryCode"),
        "country_name": data.get("countryName"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "usage_type": data.get("usageType"),
        "total_reports": int(data.get("totalReports", 0)),
        "num_distinct_users": int(data.get("numDistinctUsers", 0)),
        "last_reported_at": _parse_iso_datetime(data.get("lastReportedAt")),
        "is_whitelisted": data.get("isWhitelisted"),
        "is_tor": data.get("isTor"),
        "raw_response": payload,
        "error": None,
        "status_code": 200,
    }
