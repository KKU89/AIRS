from models import BlockedIP, Host, ResponseAction


def verify_action(action: ResponseAction) -> tuple[bool, str]:
    """Verify that the simulated or authorized response action achieved its expected state."""
    if action.action_type == "block_ip":
        blocked = BlockedIP.query.filter_by(ip_address=action.target, is_active=True).first()
        if blocked:
            return (
                True,
                f"Verified: IP {action.target} is active in blocked_ips (mode={blocked.mode}).",
            )
        return False, f"Verification failed: IP {action.target} is not active in blocked_ips."

    if action.action_type == "isolate_host":
        host = Host.query.filter_by(host_identifier=action.target).first()
        if host and host.isolation_status == "isolated":
            return (
                True,
                f"Verified: Host {action.target} status is 'isolated' (mode={host.isolation_mode}).",
            )
        return False, f"Verification failed: Host {action.target} is not marked isolated."

    return False, f"Unsupported action_type for verification: {action.action_type}"
