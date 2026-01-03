"""Tests for WAF module"""
import pytest
from app.core.waf import WAFEngine


def test_waf_initialization():
    """Test WAF engine initialization"""
    waf = WAFEngine()
    assert waf is not None
    assert len(waf.get_rules()) > 0


def test_sql_injection_detection():
    """Test SQL injection detection"""
    waf = WAFEngine()
    
    # SQL injection attempt
    is_allowed, match_info = waf.inspect_request(
        method="GET",
        path="/search",
        query_string="q=admin' OR '1'='1",
        headers={},
        body=None,
        src_ip="192.168.1.100"
    )
    
    assert is_allowed == False
    assert match_info is not None
    assert match_info["attack_type"] == "sql_injection"


def test_xss_detection():
    """Test XSS detection"""
    waf = WAFEngine()
    
    # XSS attempt
    is_allowed, match_info = waf.inspect_request(
        method="GET",
        path="/page",
        query_string="q=<script>alert('xss')</script>",
        headers={},
        body=None,
        src_ip="192.168.1.100"
    )
    
    assert is_allowed == False
    assert match_info is not None
    assert match_info["attack_type"] == "xss"


def test_path_traversal_detection():
    """Test path traversal detection"""
    waf = WAFEngine()
    
    # Path traversal attempt
    is_allowed, match_info = waf.inspect_request(
        method="GET",
        path="/../../etc/passwd",
        query_string="",
        headers={},
        body=None,
        src_ip="192.168.1.100"
    )
    
    assert is_allowed == False
    assert match_info is not None
    assert match_info["attack_type"] in ["path_traversal", "file_inclusion"]


def test_legitimate_request():
    """Test that legitimate requests pass"""
    waf = WAFEngine()
    
    # Legitimate request
    is_allowed, match_info = waf.inspect_request(
        method="GET",
        path="/index.html",
        query_string="",
        headers={"User-Agent": "Mozilla/5.0"},
        body=None,
        src_ip="192.168.1.100"
    )
    
    assert is_allowed == True
    assert match_info is None


def test_ip_blocking():
    """Test IP blocking"""
    waf = WAFEngine()
    
    # Block an IP
    waf.block_ip("192.168.1.200", "test")
    assert "192.168.1.200" in waf.blocked_ips
    
    # Try to access with blocked IP
    is_allowed, match_info = waf.inspect_request(
        method="GET",
        path="/",
        query_string="",
        headers={},
        body=None,
        src_ip="192.168.1.200"
    )
    
    assert is_allowed == False
    assert match_info["reason"] == "ip_blocked"
    
    # Unblock
    waf.unblock_ip("192.168.1.200")
    assert "192.168.1.200" not in waf.blocked_ips


def test_add_custom_rule():
    """Test adding custom WAF rule"""
    waf = WAFEngine()
    
    initial_count = len(waf.get_rules())
    
    waf.add_rule(
        rule_id="custom_1",
        name="Custom Test Rule",
        pattern="test_pattern",
        attack_type="custom",
        severity="low"
    )
    
    assert len(waf.get_rules()) == initial_count + 1

