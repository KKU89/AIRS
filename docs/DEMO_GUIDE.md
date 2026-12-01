# AIRS SOC Demonstration Guide

## 1. Login & Role Separation
- Log in as **Administrator** (`admin`) to access all 13 sidebar sections including User Management, Response Policies, and Approvals.
- Create a **Security Analyst** (`analyst`) user in **User Management** to demonstrate least-privilege RBAC (Analysts can submit alerts, check IPs, investigate incidents, and request responses, but cannot approve/execute/rollback actions or edit policies).

## 2. Rule Engine & Alert Ingestion
- Open **Alerts** -> click **Generate Demo Alert** to watch automatic rule classification.
- Open **Submit Alert** and submit:
  - `multiple_failed_login` with `attempt_count = 2` -> classified **Low**
  - `multiple_failed_login` with `attempt_count = 4` -> classified **Medium**
  - `multiple_failed_login` with `attempt_count = 7` -> classified **High** (automatically opens an Incident + queues a Pending IP block!)
  - `brute_force` with `attempt_count = 12` -> classified **Critical** (triggers Critical notification + Telegram alert if configured)

## 3. Threat Intelligence (AbuseIPDB)
- Open **Threat Intelligence**, enter a suspicious IP (e.g., `185.220.101.42`), and click **Check IP Reputation**.
- Observe the **AbuseIPDB Live** badge, confidence score, ISP, country, usage type, and total reports stored in PostgreSQL.

## 4. Automated Response Approval, Simulation & Rollback
- Open **Response Management**.
- As **Admin**, click **Approve** on a `Pending` action -> **Execute** (runs in `SIMULATION` mode, updates `Blocked IPs` or `Hosts`, verifies state) -> **Rollback** to demonstrate safe reversibility.

## 5. Audit Logs & Notifications
- Open **Notifications** to view internal dashboard alerts and Telegram delivery statuses.
- Open **Audit Logs** to verify the immutable chronological log of every login, classification, lookup, approval, execution, and rollback.
