"""Logging service for firewall events"""
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional
from loguru import logger
from enum import Enum


class LogLevel(Enum):
    """Log levels"""
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class FirewallLogger:
    """Centralized logging service for firewall events"""
    
    def __init__(self, log_dir: str = "logs", max_file_size: str = "10MB", retention: int = 7):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Configure loguru
        logger.remove()  # Remove default handler
        
        # Add file handler with rotation
        log_file = self.log_dir / "firewall.log"
        logger.add(
            str(log_file),
            rotation=max_file_size,
            retention=f"{retention} days",
            level="INFO",
            format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
            compression="zip"
        )
        
        # Add console handler
        logger.add(
            lambda msg: print(msg, end=""),
            level="INFO",
            format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level}</level> | <level>{message}</level>"
        )
        
        # Audit log file
        self.audit_log = self.log_dir / "audit.log"
    
    def log_packet_decision(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: str,
        action: str,
        rule_id: Optional[str] = None,
        reason: Optional[str] = None
    ) -> None:
        """Log a packet decision"""
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "type": "packet_decision",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "action": action,
            "rule_id": rule_id,
            "reason": reason
        }
        
        log_message = (
            f"Packet Decision: {action} | "
            f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} | "
            f"Protocol: {protocol} | Rule: {rule_id or 'default'}"
        )
        
        if action.upper() == "DENY":
            logger.warning(log_message)
        else:
            logger.info(log_message)
        
        self._write_audit_log(event)
    
    def log_rule_change(
        self,
        action: str,
        rule_id: str,
        rule_name: str,
        user: Optional[str] = None
    ) -> None:
        """Log a rule change"""
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "type": "rule_change",
            "action": action,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "user": user
        }
        
        logger.info(f"Rule Change: {action} | Rule: {rule_id} ({rule_name}) | User: {user or 'system'}")
        self._write_audit_log(event)
    
    def log_security_event(
        self,
        event_type: str,
        severity: str,
        description: str,
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """Log a security event"""
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "type": "security_event",
            "event_type": event_type,
            "severity": severity,
            "description": description,
            "details": details or {}
        }
        
        log_message = f"Security Event: {event_type} | Severity: {severity} | {description}"
        
        if severity.upper() in ["HIGH", "CRITICAL"]:
            logger.error(log_message)
        elif severity.upper() == "MEDIUM":
            logger.warning(log_message)
        else:
            logger.info(log_message)
        
        self._write_audit_log(event)
    
    def log_waf_event(
        self,
        src_ip: str,
        request_path: str,
        attack_type: str,
        matched_pattern: Optional[str] = None
    ) -> None:
        """Log a WAF event"""
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "type": "waf_event",
            "src_ip": src_ip,
            "request_path": request_path,
            "attack_type": attack_type,
            "matched_pattern": matched_pattern
        }
        
        logger.warning(
            f"WAF Alert: {attack_type} detected | "
            f"IP: {src_ip} | Path: {request_path} | Pattern: {matched_pattern or 'N/A'}"
        )
        
        self._write_audit_log(event)
    
    def _write_audit_log(self, event: Dict[str, Any]) -> None:
        """Write event to audit log file"""
        try:
            with open(self.audit_log, 'a') as f:
                f.write(json.dumps(event) + '\n')
        except Exception as e:
            logger.error(f"Failed to write audit log: {e}")
    
    def get_recent_logs(self, limit: int = 100) -> list:
        """Get recent log entries"""
        logs = []
        try:
            if self.audit_log.exists():
                with open(self.audit_log, 'r') as f:
                    lines = f.readlines()
                    for line in lines[-limit:]:
                        try:
                            logs.append(json.loads(line.strip()))
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            logger.error(f"Failed to read logs: {e}")
        
        return logs
    
    def search_logs(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        event_type: Optional[str] = None,
        src_ip: Optional[str] = None
    ) -> list:
        """Search logs with filters"""
        logs = self.get_recent_logs(limit=10000)  # Get more logs for search
        
        filtered = []
        for log in logs:
            # Filter by time
            if start_time or end_time:
                log_time = datetime.fromisoformat(log.get("timestamp", ""))
                if start_time and log_time < start_time:
                    continue
                if end_time and log_time > end_time:
                    continue
            
            # Filter by event type
            if event_type and log.get("type") != event_type:
                continue
            
            # Filter by source IP
            if src_ip and log.get("src_ip") != src_ip:
                continue
            
            filtered.append(log)
        
        return filtered

