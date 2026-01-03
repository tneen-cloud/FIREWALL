"""Web Application Firewall (WAF) module"""
import re
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import unquote
from app.services.logger import FirewallLogger
from app.services.alerting import AlertingService, AlertSeverity


class WAFRule:
    """Represents a WAF rule"""
    
    def __init__(
        self,
        rule_id: str,
        name: str,
        pattern: str,
        attack_type: str,
        severity: str = "medium",
        enabled: bool = True
    ):
        self.rule_id = rule_id
        self.name = name
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self.attack_type = attack_type
        self.severity = severity
        self.enabled = enabled
    
    def matches(self, text: str) -> bool:
        """Check if rule matches text"""
        if not self.enabled:
            return False
        return bool(self.pattern.search(text))


class WAFEngine:
    """Web Application Firewall engine"""
    
    def __init__(self):
        self.rules: List[WAFRule] = []
        self.rate_limits: Dict[str, Dict[str, Any]] = {}  # IP -> rate limit info
        self.blocked_ips: set = set()
        self.logger = FirewallLogger()
        self.alerting = AlertingService()
        self._load_default_rules()
    
    def _load_default_rules(self) -> None:
        """Load default WAF rules"""
        default_rules = [
            # SQL Injection
            {
                "rule_id": "waf_sql_1",
                "name": "SQL Injection - UNION SELECT",
                "pattern": r"(?i)(union\s+select|union\s+all\s+select)",
                "attack_type": "sql_injection",
                "severity": "high"
            },
            {
                "rule_id": "waf_sql_2",
                "name": "SQL Injection - OR 1=1",
                "pattern": r"(?i)(or\s+['\"]?1['\"]?\s*=\s*['\"]?1|or\s+['\"]?1['\"]?\s*=\s*['\"]?1)",
                "attack_type": "sql_injection",
                "severity": "high"
            },
            {
                "rule_id": "waf_sql_3",
                "name": "SQL Injection - DROP TABLE",
                "pattern": r"(?i)(drop\s+table|delete\s+from|truncate\s+table)",
                "attack_type": "sql_injection",
                "severity": "critical"
            },
            {
                "rule_id": "waf_sql_4",
                "name": "SQL Injection - EXEC",
                "pattern": r"(?i)(exec\s*\(|execute\s*\(|sp_executesql)",
                "attack_type": "sql_injection",
                "severity": "high"
            },
            # XSS
            {
                "rule_id": "waf_xss_1",
                "name": "XSS - Script Tag",
                "pattern": r"(?i)(<script[^>]*>|</script>)",
                "attack_type": "xss",
                "severity": "high"
            },
            {
                "rule_id": "waf_xss_2",
                "name": "XSS - JavaScript Protocol",
                "pattern": r"(?i)(javascript:|onerror=|onclick=|onload=|onmouseover=)",
                "attack_type": "xss",
                "severity": "high"
            },
            {
                "rule_id": "waf_xss_3",
                "name": "XSS - Eval",
                "pattern": r"(?i)(eval\s*\(|document\.cookie|document\.write)",
                "attack_type": "xss",
                "severity": "medium"
            },
            # Path Traversal
            {
                "rule_id": "waf_path_1",
                "name": "Path Traversal",
                "pattern": r"(\.\./|\.\.\\|\.\.%2f|\.\.%5c)",
                "attack_type": "path_traversal",
                "severity": "high"
            },
            # Command Injection
            {
                "rule_id": "waf_cmd_1",
                "name": "Command Injection",
                "pattern": r"(?i)(\||;|\&\&|\`|\\$\(|\$\{|\<\(|wget|curl|nc\s|netcat)",
                "attack_type": "command_injection",
                "severity": "critical"
            },
            # File Inclusion
            {
                "rule_id": "waf_file_1",
                "name": "File Inclusion",
                "pattern": r"(?i)(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ)",
                "attack_type": "file_inclusion",
                "severity": "high"
            }
        ]
        
        for rule_data in default_rules:
            rule = WAFRule(**rule_data)
            self.rules.append(rule)
    
    def add_rule(
        self,
        rule_id: str,
        name: str,
        pattern: str,
        attack_type: str,
        severity: str = "medium"
    ) -> WAFRule:
        """Add a custom WAF rule"""
        rule = WAFRule(rule_id, name, pattern, attack_type, severity)
        self.rules.append(rule)
        return rule
    
    def inspect_request(
        self,
        method: str,
        path: str,
        query_string: str,
        headers: Dict[str, str],
        body: Optional[str],
        src_ip: str
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Inspect an HTTP request.
        Returns (is_allowed, match_info)
        """
        # Check if IP is blocked
        if src_ip in self.blocked_ips:
            return False, {
                "blocked": True,
                "reason": "ip_blocked",
                "src_ip": src_ip
            }
        
        # Check rate limiting
        if not self._check_rate_limit(src_ip):
            return False, {
                "blocked": True,
                "reason": "rate_limit_exceeded",
                "src_ip": src_ip
            }
        
        # Combine all request data for inspection
        inspection_text = f"{method} {path}"
        if query_string:
            inspection_text += f"?{query_string}"
        if body:
            inspection_text += f" {body}"
        
        # Add headers to inspection
        for key, value in headers.items():
            inspection_text += f" {key}: {value}"
        
        # Decode URL encoding
        inspection_text = unquote(inspection_text)
        
        # Check against all rules
        for rule in self.rules:
            if rule.matches(inspection_text):
                match_info = {
                    "blocked": True,
                    "reason": "waf_rule_match",
                    "rule_id": rule.rule_id,
                    "rule_name": rule.name,
                    "attack_type": rule.attack_type,
                    "severity": rule.severity,
                    "matched_pattern": rule.pattern.pattern,
                    "src_ip": src_ip,
                    "path": path
                }
                
                # Log WAF event
                self.logger.log_waf_event(
                    src_ip,
                    path,
                    rule.attack_type,
                    rule.pattern.pattern
                )
                
                # Send alert
                self.alerting.alert_waf_attack(
                    rule.attack_type,
                    src_ip,
                    path,
                    rule.pattern.pattern
                )
                
                return False, match_info
        
        # Request passed WAF inspection
        return True, None
    
    def _check_rate_limit(self, src_ip: str, max_requests: int = 100, window_seconds: int = 60) -> bool:
        """Check rate limiting for an IP"""
        import time
        
        now = time.time()
        
        if src_ip not in self.rate_limits:
            self.rate_limits[src_ip] = {
                "requests": [],
                "last_reset": now
            }
        
        rate_info = self.rate_limits[src_ip]
        
        # Clean old requests outside window
        rate_info["requests"] = [
            req_time for req_time in rate_info["requests"]
            if now - req_time < window_seconds
        ]
        
        # Check if limit exceeded
        if len(rate_info["requests"]) >= max_requests:
            return False
        
        # Add current request
        rate_info["requests"].append(now)
        
        return True
    
    def block_ip(self, ip: str, reason: str = "waf_violation") -> None:
        """Block an IP address"""
        self.blocked_ips.add(ip)
        
        self.logger.log_security_event(
            "waf_ip_blocked",
            "HIGH",
            f"IP blocked by WAF: {ip}",
            {"ip": ip, "reason": reason}
        )
        
        self.alerting.send_alert(
            "waf_ip_blocked",
            AlertSeverity.HIGH,
            f"IP blocked by WAF: {ip}",
            {"ip": ip, "reason": reason}
        )
    
    def unblock_ip(self, ip: str) -> None:
        """Unblock an IP address"""
        self.blocked_ips.discard(ip)
        
        self.logger.log_security_event(
            "waf_ip_unblocked",
            "INFO",
            f"IP unblocked by WAF: {ip}",
            {"ip": ip}
        )
    
    def get_rules(self) -> List[Dict[str, Any]]:
        """Get all WAF rules"""
        return [
            {
                "rule_id": rule.rule_id,
                "name": rule.name,
                "attack_type": rule.attack_type,
                "severity": rule.severity,
                "enabled": rule.enabled
            }
            for rule in self.rules
        ]
    
    def enable_rule(self, rule_id: str) -> bool:
        """Enable a WAF rule"""
        for rule in self.rules:
            if rule.rule_id == rule_id:
                rule.enabled = True
                return True
        return False
    
    def disable_rule(self, rule_id: str) -> bool:
        """Disable a WAF rule"""
        for rule in self.rules:
            if rule.rule_id == rule_id:
                rule.enabled = False
                return True
        return False

