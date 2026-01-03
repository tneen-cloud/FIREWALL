"""Alerting service for firewall events"""
import asyncio
from typing import List, Dict, Any, Optional
from datetime import datetime
from enum import Enum
from loguru import logger


class AlertSeverity(Enum):
    """Alert severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertChannel:
    """Base class for alert channels"""
    
    async def send(self, alert: Dict[str, Any]) -> bool:
        """Send an alert through this channel"""
        raise NotImplementedError


class ConsoleAlertChannel(AlertChannel):
    """Console alert channel (for testing)"""
    
    async def send(self, alert: Dict[str, Any]) -> bool:
        """Print alert to console"""
        print(f"\n{'='*60}")
        print(f"ALERT: {alert.get('severity', 'unknown').upper()}")
        print(f"Time: {alert.get('timestamp')}")
        print(f"Type: {alert.get('alert_type')}")
        print(f"Message: {alert.get('message')}")
        if alert.get('details'):
            print(f"Details: {alert.get('details')}")
        print(f"{'='*60}\n")
        return True


class EmailAlertChannel(AlertChannel):
    """Email alert channel (placeholder - requires SMTP configuration)"""
    
    def __init__(self, smtp_server: str, smtp_port: int, from_email: str, to_emails: List[str]):
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.from_email = from_email
        self.to_emails = to_emails
    
    async def send(self, alert: Dict[str, Any]) -> bool:
        """Send alert via email"""
        # In production, implement actual email sending
        logger.info(f"Email alert would be sent to {self.to_emails}: {alert.get('message')}")
        return True


class WebhookAlertChannel(AlertChannel):
    """Webhook alert channel (for Slack, Discord, etc.)"""
    
    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url
    
    async def send(self, alert: Dict[str, Any]) -> bool:
        """Send alert via webhook"""
        try:
            import httpx
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.webhook_url,
                    json=alert,
                    timeout=5.0
                )
                return response.status_code == 200
        except Exception as e:
            logger.error(f"Failed to send webhook alert: {e}")
            return False


class AlertingService:
    """Centralized alerting service"""
    
    def __init__(self):
        self.channels: List[AlertChannel] = []
        self.alert_history: List[Dict[str, Any]] = []
        self.max_history = 1000
        self.rate_limit: Dict[str, datetime] = {}  # Rate limiting per alert type
    
    def add_channel(self, channel: AlertChannel) -> None:
        """Add an alert channel"""
        self.channels.append(channel)
    
    def remove_channel(self, channel: AlertChannel) -> None:
        """Remove an alert channel"""
        if channel in self.channels:
            self.channels.remove(channel)
    
    async def send_alert(
        self,
        alert_type: str,
        severity: AlertSeverity,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        rate_limit_seconds: int = 60
    ) -> None:
        """Send an alert through all configured channels"""
        # Rate limiting
        rate_key = f"{alert_type}_{severity.value}"
        if rate_key in self.rate_limit:
            last_sent = self.rate_limit[rate_key]
            time_diff = (datetime.utcnow() - last_sent).total_seconds()
            if time_diff < rate_limit_seconds:
                return  # Skip if within rate limit window
        
        alert = {
            "timestamp": datetime.utcnow().isoformat(),
            "alert_type": alert_type,
            "severity": severity.value,
            "message": message,
            "details": details or {}
        }
        
        # Add to history
        self.alert_history.append(alert)
        if len(self.alert_history) > self.max_history:
            self.alert_history.pop(0)
        
        # Update rate limit
        self.rate_limit[rate_key] = datetime.utcnow()
        
        # Send through all channels
        tasks = [channel.send(alert) for channel in self.channels]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"Failed to send alert through channel {i}: {result}")
    
    async def alert_packet_denied(
        self,
        src_ip: str,
        dst_ip: str,
        reason: str,
        count: int = 1
    ) -> None:
        """Alert on denied packets"""
        severity = AlertSeverity.HIGH if count > 10 else AlertSeverity.MEDIUM
        await self.send_alert(
            alert_type="packet_denied",
            severity=severity,
            message=f"Packet denied: {src_ip} -> {dst_ip}",
            details={
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "reason": reason,
                "count": count
            }
        )
    
    async def alert_security_threat(
        self,
        threat_type: str,
        description: str,
        src_ip: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """Alert on security threats"""
        severity = AlertSeverity.CRITICAL
        await self.send_alert(
            alert_type="security_threat",
            severity=severity,
            message=f"Security threat detected: {threat_type}",
            details={
                "threat_type": threat_type,
                "description": description,
                "src_ip": src_ip,
                **(details or {})
            }
        )
    
    async def alert_waf_attack(
        self,
        attack_type: str,
        src_ip: str,
        path: str,
        pattern: Optional[str] = None
    ) -> None:
        """Alert on WAF attacks"""
        await self.send_alert(
            alert_type="waf_attack",
            severity=AlertSeverity.HIGH,
            message=f"WAF attack detected: {attack_type}",
            details={
                "attack_type": attack_type,
                "src_ip": src_ip,
                "path": path,
                "pattern": pattern
            }
        )
    
    async def alert_rule_violation(
        self,
        rule_id: str,
        rule_name: str,
        violation_details: Dict[str, Any]
    ) -> None:
        """Alert on rule violations"""
        await self.send_alert(
            alert_type="rule_violation",
            severity=AlertSeverity.MEDIUM,
            message=f"Rule violation: {rule_name}",
            details={
                "rule_id": rule_id,
                "rule_name": rule_name,
                **violation_details
            }
        )
    
    def get_recent_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent alerts"""
        return self.alert_history[-limit:]
    
    def get_alerts_by_severity(self, severity: AlertSeverity) -> List[Dict[str, Any]]:
        """Get alerts filtered by severity"""
        return [
            alert for alert in self.alert_history
            if alert.get("severity") == severity.value
        ]

