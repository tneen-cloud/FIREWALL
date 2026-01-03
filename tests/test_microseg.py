"""Tests for micro-segmentation module"""
import pytest
from app.core.microseg import MicroSegmentationEngine, SegmentationPolicy


def test_microseg_initialization():
    """Test micro-segmentation engine initialization"""
    ms = MicroSegmentationEngine()
    assert ms is not None


def test_add_segment():
    """Test adding a network segment"""
    ms = MicroSegmentationEngine()
    
    segment = ms.add_segment(
        name="web_tier",
        cidr="10.0.1.0/24",
        tags=["web", "public"]
    )
    
    assert segment is not None
    assert segment.name == "web_tier"
    assert segment.contains("10.0.1.10")
    assert not segment.contains("10.0.2.10")


def test_get_segment_for_ip():
    """Test getting segment for IP"""
    ms = MicroSegmentationEngine()
    
    ms.add_segment("web_tier", "10.0.1.0/24")
    ms.add_segment("app_tier", "10.0.2.0/24")
    
    assert ms.get_segment_for_ip("10.0.1.50") == "web_tier"
    assert ms.get_segment_for_ip("10.0.2.50") == "app_tier"
    assert ms.get_segment_for_ip("10.0.3.50") is None


def test_policy_check():
    """Test policy checking"""
    ms = MicroSegmentationEngine()
    
    # Add segments
    ms.add_segment("web_tier", "10.0.1.0/24")
    ms.add_segment("app_tier", "10.0.2.0/24")
    ms.add_segment("db_tier", "10.0.3.0/24")
    
    # Add policy: web_tier can access app_tier on port 8080
    policy = SegmentationPolicy(
        policy_id="policy_1",
        name="Web to App",
        source_segments=["web_tier"],
        destination_segments=["app_tier"],
        allowed_ports=[8080],
        allowed_protocols=["tcp"]
    )
    ms.add_policy(policy)
    
    # Check allowed traffic
    is_allowed, policy_id = ms.check_policy(
        src_ip="10.0.1.10",
        dst_ip="10.0.2.10",
        dst_port=8080,
        protocol="tcp"
    )
    assert is_allowed == True
    assert policy_id == "policy_1"
    
    # Check denied traffic (wrong port)
    is_allowed, _ = ms.check_policy(
        src_ip="10.0.1.10",
        dst_ip="10.0.2.10",
        dst_port=3306,
        protocol="tcp"
    )
    assert is_allowed == False
    
    # Check denied traffic (wrong segment)
    is_allowed, _ = ms.check_policy(
        src_ip="10.0.1.10",
        dst_ip="10.0.3.10",
        dst_port=3306,
        protocol="tcp"
    )
    assert is_allowed == False


def test_default_deny():
    """Test default deny for unknown segments"""
    ms = MicroSegmentationEngine()
    
    # No segments or policies defined
    
    # Traffic from unknown segment should be denied
    is_allowed, _ = ms.check_policy(
        src_ip="10.0.1.10",
        dst_ip="10.0.2.10",
        dst_port=80,
        protocol="tcp"
    )
    assert is_allowed == False


def test_wildcard_policy():
    """Test wildcard policies"""
    ms = MicroSegmentationEngine()
    
    ms.add_segment("admin_network", "10.0.10.0/24")
    ms.add_segment("web_tier", "10.0.1.0/24")
    
    # Policy: admin can access everything
    policy = SegmentationPolicy(
        policy_id="policy_admin",
        name="Admin to All",
        source_segments=["admin_network"],
        destination_segments=["*"],
        allowed_ports=[],
        allowed_protocols=["tcp", "udp"]
    )
    ms.add_policy(policy)
    
    # Admin should be able to access web tier
    is_allowed, _ = ms.check_policy(
        src_ip="10.0.10.10",
        dst_ip="10.0.1.10",
        dst_port=80,
        protocol="tcp"
    )
    assert is_allowed == True

