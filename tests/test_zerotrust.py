"""Tests for Zero-Trust module"""
import pytest
from app.core.zerotrust import ZeroTrustEngine


def test_zerotrust_initialization():
    """Test Zero-Trust engine initialization"""
    zt = ZeroTrustEngine()
    assert zt is not None


def test_identity_registration():
    """Test identity registration"""
    zt = ZeroTrustEngine()
    
    token = zt.register_identity(
        identity_id="user_123",
        source_ip="192.168.1.100",
        metadata={"username": "testuser"}
    )
    
    assert token is not None
    assert token.identity_id == "user_123"
    assert token.source_ip == "192.168.1.100"


def test_identity_verification():
    """Test identity verification"""
    zt = ZeroTrustEngine()
    
    # Register identity
    zt.register_identity("user_123", "192.168.1.100")
    
    # Verify with correct IP
    result = zt.verify_identity("user_123", "192.168.1.100", "access")
    assert result == True
    
    # Verify with wrong IP
    result = zt.verify_identity("user_123", "192.168.1.200", "access")
    assert result == False


def test_unknown_identity():
    """Test handling of unknown identity"""
    zt = ZeroTrustEngine()
    
    # Try to verify unknown identity
    result = zt.verify_identity("unknown_user", "192.168.1.100", "access")
    assert result == False


def test_ip_blocking():
    """Test IP blocking"""
    zt = ZeroTrustEngine()
    
    # Register identity
    zt.register_identity("user_123", "192.168.1.100")
    
    # Block IP
    zt.block_ip("192.168.1.100", "test")
    
    # Try to verify - should fail
    result = zt.verify_identity("user_123", "192.168.1.100", "access")
    assert result == False
    
    # Unblock
    zt.unblock_ip("192.168.1.100")
    
    # Should work now
    result = zt.verify_identity("user_123", "192.168.1.100", "access")
    assert result == True


def test_policy_enforcement():
    """Test policy enforcement"""
    zt = ZeroTrustEngine()
    
    # Register identity
    zt.register_identity("user_123", "192.168.1.100")
    
    # Set policy
    zt.set_policy("user_123", {
        "allowed_actions": ["read", "write"]
    })
    
    # Verify with allowed action
    result = zt.verify_identity("user_123", "192.168.1.100", "read")
    assert result == True
    
    # Verify with disallowed action
    result = zt.verify_identity("user_123", "192.168.1.100", "delete")
    assert result == False

