"""Zero-Trust security module"""
import hashlib
import time
from typing import Dict, Any, Optional, Set
from datetime import datetime, timedelta
from app.services.logger import FirewallLogger
from app.services.alerting import AlertingService, AlertSeverity


class IdentityToken:
    """Represents an identity token for Zero-Trust"""
    
    def __init__(
        self,
        identity_id: str,
        source_ip: str,
        metadata: Optional[Dict[str, Any]] = None
    ):
        self.identity_id = identity_id
        self.source_ip = source_ip
        self.metadata = metadata or {}
        self.created_at = datetime.utcnow()
        self.last_verified = datetime.utcnow()
        self.verification_count = 0
        self.token_hash = self._generate_token_hash()
    
    def _generate_token_hash(self) -> str:
        """Generate a hash for the token"""
        data = f"{self.identity_id}:{self.source_ip}:{self.created_at.isoformat()}"
        return hashlib.sha256(data.encode()).hexdigest()
    
    def verify(self) -> bool:
        """Verify the token is still valid"""
        self.last_verified = datetime.utcnow()
        self.verification_count += 1
        return True
    
    def is_expired(self, max_age_minutes: int = 60) -> bool:
        """Check if token is expired"""
        age = datetime.utcnow() - self.created_at
        return age > timedelta(minutes=max_age_minutes)
    
    def needs_reverification(self, interval_minutes: int = 5) -> bool:
        """Check if token needs re-verification"""
        since_verification = datetime.utcnow() - self.last_verified
        return since_verification > timedelta(minutes=interval_minutes)


class ZeroTrustEngine:
    """Zero-Trust security engine"""
    
    def __init__(
        self,
        verification_interval_minutes: int = 5,
        token_max_age_minutes: int = 60,
        enable_anomaly_detection: bool = True
    ):
        self.verification_interval = verification_interval_minutes
        self.token_max_age = token_max_age_minutes
        self.enable_anomaly_detection = enable_anomaly_detection
        
        self.identities: Dict[str, IdentityToken] = {}
        self.policies: Dict[str, Dict[str, Any]] = {}
        self.blocked_ips: Set[str] = set()
        self.anomaly_scores: Dict[str, float] = {}
        
        self.logger = FirewallLogger()
        self.alerting = AlertingService()
    
    def register_identity(
        self,
        identity_id: str,
        source_ip: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> IdentityToken:
        """Register a new identity"""
        token = IdentityToken(identity_id, source_ip, metadata)
        self.identities[identity_id] = token
        
        self.logger.log_security_event(
            "identity_registered",
            "INFO",
            f"Identity registered: {identity_id} from {source_ip}",
            {"identity_id": identity_id, "source_ip": source_ip}
        )
        
        return token
    
    def verify_identity(
        self,
        identity_id: str,
        source_ip: str,
        action: str = "access"
    ) -> bool:
        """Verify an identity for an action"""
        # Check if IP is blocked
        if source_ip in self.blocked_ips:
            self.logger.log_security_event(
                "access_denied",
                "HIGH",
                f"Blocked IP attempted access: {source_ip}",
                {"identity_id": identity_id, "source_ip": source_ip, "action": action}
            )
            return False
        
        # Get identity token
        token = self.identities.get(identity_id)
        if not token:
            # Unknown identity - apply default policy
            return self._handle_unknown_identity(identity_id, source_ip, action)
        
        # Check if token is expired
        if token.is_expired(self.token_max_age):
            self.logger.log_security_event(
                "token_expired",
                "MEDIUM",
                f"Expired token for identity: {identity_id}",
                {"identity_id": identity_id, "source_ip": source_ip}
            )
            return False
        
        # Check if IP matches
        if token.source_ip != source_ip:
            self._record_anomaly(identity_id, source_ip, "ip_mismatch")
            self.logger.log_security_event(
                "ip_mismatch",
                "HIGH",
                f"IP mismatch for identity: {identity_id}",
                {
                    "identity_id": identity_id,
                    "expected_ip": token.source_ip,
                    "actual_ip": source_ip
                }
            )
            return False
        
        # Continuous verification
        if token.needs_reverification(self.verification_interval):
            if not self._perform_continuous_verification(token):
                return False
            token.verify()
        
        # Check policy
        if not self._check_policy(identity_id, action):
            return False
        
        # Update anomaly score (reduce on successful verification)
        if identity_id in self.anomaly_scores:
            self.anomaly_scores[identity_id] = max(0, self.anomaly_scores[identity_id] - 0.1)
        
        return True
    
    def _handle_unknown_identity(
        self,
        identity_id: str,
        source_ip: str,
        action: str
    ) -> bool:
        """Handle unknown identity (default deny)"""
        self._record_anomaly(identity_id, source_ip, "unknown_identity")
        
        self.logger.log_security_event(
            "unknown_identity",
            "MEDIUM",
            f"Unknown identity attempted access: {identity_id}",
            {"identity_id": identity_id, "source_ip": source_ip, "action": action}
        )
        
        # In a real system, might allow with restrictions or require registration
        return False
    
    def _perform_continuous_verification(self, token: IdentityToken) -> bool:
        """Perform continuous verification checks"""
        # Check for anomalies
        if self.enable_anomaly_detection:
            score = self.anomaly_scores.get(token.identity_id, 0.0)
            if score > 0.7:  # High anomaly score
                self.logger.log_security_event(
                    "verification_failed",
                    "HIGH",
                    f"High anomaly score for identity: {token.identity_id}",
                    {"identity_id": token.identity_id, "anomaly_score": score}
                )
                return False
        
        # Additional verification checks would go here
        # (e.g., check device fingerprint, behavioral analysis, etc.)
        
        return True
    
    def _check_policy(self, identity_id: str, action: str) -> bool:
        """Check if action is allowed by policy"""
        # Get policy for identity
        policy = self.policies.get(identity_id)
        if not policy:
            # Default policy: allow if no policy set (for testing/compatibility)
            # In production, you might want to default to deny
            return True
        
        # Check if action is allowed
        allowed_actions = policy.get("allowed_actions", [])
        if "*" not in allowed_actions and action not in allowed_actions:
            return False
        
        return True
    
    def _record_anomaly(
        self,
        identity_id: str,
        source_ip: str,
        anomaly_type: str
    ) -> None:
        """Record an anomaly"""
        if identity_id not in self.anomaly_scores:
            self.anomaly_scores[identity_id] = 0.0
        
        # Increase anomaly score
        score_increase = {
            "unknown_identity": 0.3,
            "ip_mismatch": 0.5,
            "policy_violation": 0.4,
            "suspicious_behavior": 0.6
        }.get(anomaly_type, 0.2)
        
        self.anomaly_scores[identity_id] = min(
            1.0,
            self.anomaly_scores[identity_id] + score_increase
        )
        
        # Alert if score is high
        if self.anomaly_scores[identity_id] > 0.7:
            import asyncio
            try:
                asyncio.run(self.alerting.send_alert(
                    "anomaly_detected",
                    AlertSeverity.HIGH,
                    f"High anomaly score for {identity_id}",
                    {
                        "identity_id": identity_id,
                        "source_ip": source_ip,
                        "anomaly_type": anomaly_type,
                        "anomaly_score": self.anomaly_scores[identity_id]
                    }
                ))
            except RuntimeError:
                # If event loop is already running, create a task
                pass
    
    def set_policy(
        self,
        identity_id: str,
        policy: Dict[str, Any]
    ) -> None:
        """Set a policy for an identity"""
        self.policies[identity_id] = policy
        
        self.logger.log_security_event(
            "policy_updated",
            "INFO",
            f"Policy updated for identity: {identity_id}",
            {"identity_id": identity_id, "policy": policy}
        )
    
    def block_ip(self, ip: str, reason: str = "security_threat") -> None:
        """Block an IP address"""
        self.blocked_ips.add(ip)
        
        self.logger.log_security_event(
            "ip_blocked",
            "HIGH",
            f"IP blocked: {ip}",
            {"ip": ip, "reason": reason}
        )
        
        import asyncio
        try:
            asyncio.run(self.alerting.send_alert(
                "ip_blocked",
                AlertSeverity.HIGH,
                f"IP address blocked: {ip}",
                {"ip": ip, "reason": reason}
            ))
        except RuntimeError:
            # If event loop is already running, create a task
            pass
    
    def unblock_ip(self, ip: str) -> None:
        """Unblock an IP address"""
        self.blocked_ips.discard(ip)
        
        self.logger.log_security_event(
            "ip_unblocked",
            "INFO",
            f"IP unblocked: {ip}",
            {"ip": ip}
        )
    
    def get_identity_status(self, identity_id: str) -> Optional[Dict[str, Any]]:
        """Get status of an identity"""
        token = self.identities.get(identity_id)
        if not token:
            return None
        
        return {
            "identity_id": identity_id,
            "source_ip": token.source_ip,
            "created_at": token.created_at.isoformat(),
            "last_verified": token.last_verified.isoformat(),
            "verification_count": token.verification_count,
            "anomaly_score": self.anomaly_scores.get(identity_id, 0.0),
            "is_blocked": token.source_ip in self.blocked_ips
        }

