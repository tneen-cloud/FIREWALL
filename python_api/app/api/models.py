"""Pydantic models for API requests/responses"""
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


class RuleCreate(BaseModel):
    """Model for creating a firewall rule"""
    id: str
    name: str
    action: str = Field(..., pattern="^(allow|deny|log)$")
    priority: int
    conditions: Dict[str, Any]
    log: bool = True
    enabled: Optional[bool] = True


class RuleUpdate(BaseModel):
    """Model for updating a firewall rule"""
    name: Optional[str] = None
    action: Optional[str] = Field(None, pattern="^(allow|deny|log)$")
    priority: Optional[int] = None
    conditions: Optional[Dict[str, Any]] = None
    log: Optional[bool] = None
    enabled: Optional[bool] = None


class RuleResponse(BaseModel):
    """Model for firewall rule response"""
    id: str
    name: str
    action: str
    priority: int
    conditions: Dict[str, Any]
    log: bool
    enabled: bool


class StatusResponse(BaseModel):
    """Model for firewall status response"""
    status: str
    rules_count: int
    stats: Dict[str, Any]
    uptime: str


class LogEntry(BaseModel):
    """Model for log entry"""
    timestamp: str
    type: str
    details: Dict[str, Any]


class AlertResponse(BaseModel):
    """Model for alert response"""
    timestamp: str
    alert_type: str
    severity: str
    message: str
    details: Dict[str, Any]


class PolicyCreate(BaseModel):
    """Model for creating a micro-segmentation policy"""
    policy_id: str
    name: str
    source_segments: List[str]
    destination_segments: List[str]
    allowed_ports: Optional[List[int]] = None
    allowed_protocols: Optional[List[str]] = None
    action: str = "allow"


class SegmentCreate(BaseModel):
    """Model for creating a network segment"""
    name: str
    cidr: str
    tags: Optional[List[str]] = None
    metadata: Optional[Dict[str, Any]] = None


class IdentityRegister(BaseModel):
    """Model for registering an identity"""
    identity_id: str
    source_ip: str
    metadata: Optional[Dict[str, Any]] = None


class IdentityVerify(BaseModel):
    """Model for verifying an identity"""
    identity_id: str
    source_ip: str
    action: str = "access"


class WAFRuleCreate(BaseModel):
    """Model for creating a WAF rule"""
    rule_id: str
    name: str
    pattern: str
    attack_type: str
    severity: str = "medium"


class ErrorResponse(BaseModel):
    """Model for error response"""
    error: str
    detail: Optional[str] = None

