from database import db
from utils.time_utils import isoformat_utc, utc_now


class ThreatIntelligence(db.Model):
    __tablename__ = "threat_intelligence"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    ip_version = db.Column(db.Integer, nullable=False, default=4)
    abuse_confidence_score = db.Column(db.Integer, nullable=True)
    country_code = db.Column(db.String(10), nullable=True)
    country_name = db.Column(db.String(100), nullable=True)
    isp = db.Column(db.String(255), nullable=True)
    domain = db.Column(db.String(255), nullable=True)
    usage_type = db.Column(db.String(120), nullable=True)
    total_reports = db.Column(db.Integer, nullable=False, default=0)
    num_distinct_users = db.Column(db.Integer, nullable=False, default=0)
    last_reported_at = db.Column(db.DateTime(timezone=True), nullable=True)
    is_whitelisted = db.Column(db.Boolean, nullable=True)
    is_tor = db.Column(db.Boolean, nullable=True)
    source_mode = db.Column(db.String(32), nullable=False, default="live_api", index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False)
    raw_response = db.Column(db.JSON, nullable=True)
    error_message = db.Column(db.Text, nullable=True)
    checked_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    checked_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    checked_by = db.relationship("User", back_populates="threat_checks")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "ip_version": self.ip_version,
            "abuse_confidence_score": self.abuse_confidence_score,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "isp": self.isp,
            "domain": self.domain,
            "usage_type": self.usage_type,
            "total_reports": self.total_reports,
            "num_distinct_users": self.num_distinct_users,
            "last_reported_at": isoformat_utc(self.last_reported_at),
            "is_whitelisted": self.is_whitelisted,
            "is_tor": self.is_tor,
            "source_mode": self.source_mode,
            "is_demo": self.is_demo,
            "error_message": self.error_message,
            "checked_by_id": self.checked_by_id,
            "checked_by": self.checked_by.username if self.checked_by else None,
            "checked_at": isoformat_utc(self.checked_at),
        }
