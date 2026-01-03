"""API routes for firewall management"""
from fastapi import APIRouter, HTTPException, Depends, Query
from typing import List, Optional
from datetime import datetime
from app.api.models import (
    RuleCreate, RuleUpdate, RuleResponse, StatusResponse,
    LogEntry, AlertResponse, PolicyCreate, SegmentCreate,
    IdentityRegister, IdentityVerify, WAFRuleCreate, ErrorResponse
)
from app.core.firewall import FirewallManager
from app.core.zerotrust import ZeroTrustEngine
from app.core.microseg import MicroSegmentationEngine, SegmentationPolicy
from app.core.waf import WAFEngine
from app.services.logger import FirewallLogger
from app.services.alerting import AlertingService

# Initialize components
firewall_manager = FirewallManager()
zerotrust = ZeroTrustEngine()
microseg = MicroSegmentationEngine()
waf = WAFEngine()
logger = FirewallLogger()
alerting = AlertingService()

router = APIRouter(prefix="/api/v1", tags=["firewall"])


@router.get("/status", response_model=StatusResponse)
async def get_status():
    """Get firewall status"""
    status = firewall_manager.get_status()
    return StatusResponse(**status)


@router.get("/rules", response_model=List[RuleResponse])
async def get_rules():
    """Get all firewall rules"""
    rules = firewall_manager.get_rules()
    return [RuleResponse(**rule) for rule in rules]


@router.get("/rules/{rule_id}", response_model=RuleResponse)
async def get_rule(rule_id: str):
    """Get a specific firewall rule"""
    rule = firewall_manager.get_rule(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return RuleResponse(**rule)


@router.post("/rules", response_model=RuleResponse, status_code=201)
async def create_rule(rule: RuleCreate):
    """Create a new firewall rule"""
    rule_dict = rule.dict()
    if not firewall_manager.add_rule(rule_dict):
        raise HTTPException(status_code=400, detail="Failed to create rule")
    return RuleResponse(**rule_dict)


@router.put("/rules/{rule_id}", response_model=RuleResponse)
async def update_rule(rule_id: str, rule_update: RuleUpdate):
    """Update an existing firewall rule"""
    updates = rule_update.dict(exclude_unset=True)
    if not firewall_manager.update_rule(rule_id, updates):
        raise HTTPException(status_code=404, detail="Rule not found")
    rule = firewall_manager.get_rule(rule_id)
    return RuleResponse(**rule)


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: str):
    """Delete a firewall rule"""
    if not firewall_manager.delete_rule(rule_id):
        raise HTTPException(status_code=404, detail="Rule not found")


@router.get("/logs", response_model=List[LogEntry])
async def get_logs(
    limit: int = Query(100, ge=1, le=1000),
    event_type: Optional[str] = None,
    src_ip: Optional[str] = None
):
    """Get firewall logs"""
    logs = logger.get_recent_logs(limit=limit)
    
    # Apply filters
    if event_type or src_ip:
        filtered = []
        for log in logs:
            if event_type and log.get("type") != event_type:
                continue
            if src_ip and log.get("src_ip") != src_ip:
                continue
            filtered.append(log)
        logs = filtered
    
    return [LogEntry(**log) for log in logs]


@router.get("/alerts", response_model=List[AlertResponse])
async def get_alerts(limit: int = Query(100, ge=1, le=1000)):
    """Get recent alerts"""
    alerts = alerting.get_recent_alerts(limit=limit)
    return [AlertResponse(**alert) for alert in alerts]


# Zero-Trust endpoints
@router.post("/zerotrust/identities")
async def register_identity(identity: IdentityRegister):
    """Register a new identity"""
    token = zerotrust.register_identity(
        identity.identity_id,
        identity.source_ip,
        identity.metadata
    )
    return {
        "identity_id": identity.identity_id,
        "token_hash": token.token_hash,
        "created_at": token.created_at.isoformat()
    }


@router.post("/zerotrust/verify")
async def verify_identity(verify: IdentityVerify):
    """Verify an identity"""
    is_allowed = zerotrust.verify_identity(
        verify.identity_id,
        verify.source_ip,
        verify.action
    )
    return {
        "allowed": is_allowed,
        "identity_id": verify.identity_id
    }


@router.get("/zerotrust/identities/{identity_id}")
async def get_identity_status(identity_id: str):
    """Get identity status"""
    status = zerotrust.get_identity_status(identity_id)
    if not status:
        raise HTTPException(status_code=404, detail="Identity not found")
    return status


@router.post("/zerotrust/block/{ip}")
async def block_ip(ip: str, reason: str = "security_threat"):
    """Block an IP address"""
    zerotrust.block_ip(ip, reason)
    return {"message": f"IP {ip} blocked", "reason": reason}


@router.post("/zerotrust/unblock/{ip}")
async def unblock_ip(ip: str):
    """Unblock an IP address"""
    zerotrust.unblock_ip(ip)
    return {"message": f"IP {ip} unblocked"}


# Micro-segmentation endpoints
@router.post("/microseg/segments")
async def create_segment(segment: SegmentCreate):
    """Create a network segment"""
    seg = microseg.add_segment(
        segment.name,
        segment.cidr,
        segment.tags,
        segment.metadata
    )
    return {
        "name": seg.name,
        "cidr": str(seg.network),
        "tags": seg.tags
    }


@router.get("/microseg/segments")
async def get_segments():
    """Get all network segments"""
    segments = microseg.get_segments()
    return [
        {
            "name": name,
            "cidr": str(seg.network),
            "tags": seg.tags,
            "metadata": seg.metadata
        }
        for name, seg in segments.items()
    ]


@router.get("/microseg/segments/{name}")
async def get_segment(name: str):
    """Get a specific segment"""
    info = microseg.get_segment_info(name)
    if not info:
        raise HTTPException(status_code=404, detail="Segment not found")
    return info


@router.delete("/microseg/segments/{name}")
async def delete_segment(name: str):
    """Delete a network segment"""
    if not microseg.remove_segment(name):
        raise HTTPException(status_code=404, detail="Segment not found")
    return {"message": f"Segment {name} deleted"}


@router.post("/microseg/policies")
async def create_policy(policy: PolicyCreate):
    """Create a micro-segmentation policy"""
    seg_policy = SegmentationPolicy(
        policy.policy_id,
        policy.name,
        policy.source_segments,
        policy.destination_segments,
        policy.allowed_ports,
        policy.allowed_protocols,
        policy.action
    )
    microseg.add_policy(seg_policy)
    return {
        "policy_id": policy.policy_id,
        "name": policy.name,
        "source_segments": policy.source_segments,
        "destination_segments": policy.destination_segments
    }


@router.get("/microseg/policies")
async def get_policies():
    """Get all micro-segmentation policies"""
    policies = microseg.get_policies()
    return [
        {
            "policy_id": pid,
            "name": policy.name,
            "source_segments": policy.source_segments,
            "destination_segments": policy.destination_segments,
            "allowed_ports": policy.allowed_ports,
            "allowed_protocols": policy.allowed_protocols,
            "action": policy.action
        }
        for pid, policy in policies.items()
    ]


@router.delete("/microseg/policies/{policy_id}")
async def delete_policy(policy_id: str):
    """Delete a micro-segmentation policy"""
    if not microseg.remove_policy(policy_id):
        raise HTTPException(status_code=404, detail="Policy not found")
    return {"message": f"Policy {policy_id} deleted"}


# WAF endpoints
@router.get("/waf/rules")
async def get_waf_rules():
    """Get all WAF rules"""
    return waf.get_rules()


@router.post("/waf/rules")
async def create_waf_rule(rule: WAFRuleCreate):
    """Create a custom WAF rule"""
    waf_rule = waf.add_rule(
        rule.rule_id,
        rule.name,
        rule.pattern,
        rule.attack_type,
        rule.severity
    )
    return {
        "rule_id": waf_rule.rule_id,
        "name": waf_rule.name,
        "attack_type": waf_rule.attack_type,
        "severity": waf_rule.severity
    }


@router.post("/waf/rules/{rule_id}/enable")
async def enable_waf_rule(rule_id: str):
    """Enable a WAF rule"""
    if not waf.enable_rule(rule_id):
        raise HTTPException(status_code=404, detail="WAF rule not found")
    return {"message": f"WAF rule {rule_id} enabled"}


@router.post("/waf/rules/{rule_id}/disable")
async def disable_waf_rule(rule_id: str):
    """Disable a WAF rule"""
    if not waf.disable_rule(rule_id):
        raise HTTPException(status_code=404, detail="WAF rule not found")
    return {"message": f"WAF rule {rule_id} disabled"}


@router.post("/waf/block/{ip}")
async def block_waf_ip(ip: str, reason: str = "waf_violation"):
    """Block an IP address via WAF"""
    waf.block_ip(ip, reason)
    return {"message": f"IP {ip} blocked by WAF", "reason": reason}


@router.post("/waf/unblock/{ip}")
async def unblock_waf_ip(ip: str):
    """Unblock an IP address via WAF"""
    waf.unblock_ip(ip)
    return {"message": f"IP {ip} unblocked by WAF"}


@router.post("/waf/inspect")
async def inspect_request(
    method: str,
    path: str,
    query_string: str = "",
    src_ip: str = "127.0.0.1",
    headers: dict = {},
    body: Optional[str] = None
):
    """Inspect an HTTP request through WAF"""
    is_allowed, match_info = waf.inspect_request(
        method, path, query_string, headers, body, src_ip
    )
    
    return {
        "allowed": is_allowed,
        "match_info": match_info
    }

