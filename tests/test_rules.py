"""Tests for firewall rules"""
import pytest
from app.core.firewall import FirewallManager


def test_firewall_manager_initialization():
    """Test firewall manager initialization"""
    manager = FirewallManager()
    assert manager is not None
    assert isinstance(manager.get_rules(), list)


def test_add_rule():
    """Test adding a rule"""
    import uuid
    manager = FirewallManager()
    
    # Use unique ID to avoid conflicts
    unique_id = f"test_rule_{uuid.uuid4().hex[:8]}"
    rule = {
        "id": unique_id,
        "name": "Test Rule",
        "action": "allow",
        "priority": 100,
        "conditions": {
            "protocol": "tcp",
            "dst_port": "80"
        },
        "log": True,
        "enabled": True
    }
    
    result = manager.add_rule(rule)
    assert result == True
    
    retrieved = manager.get_rule(unique_id)
    assert retrieved is not None
    assert retrieved["name"] == "Test Rule"


def test_delete_rule():
    """Test deleting a rule"""
    manager = FirewallManager()
    
    rule = {
        "id": "test_rule_2",
        "name": "Test Rule 2",
        "action": "deny",
        "priority": 50,
        "conditions": {
            "protocol": "tcp"
        },
        "log": True,
        "enabled": True
    }
    
    manager.add_rule(rule)
    assert manager.get_rule("test_rule_2") is not None
    
    result = manager.delete_rule("test_rule_2")
    assert result == True
    assert manager.get_rule("test_rule_2") is None


def test_rule_validation():
    """Test rule validation"""
    manager = FirewallManager()
    
    # Invalid rule (missing required fields)
    invalid_rule = {
        "id": "invalid",
        "name": "Invalid"
    }
    
    result = manager.add_rule(invalid_rule)
    assert result == False


def test_get_stats():
    """Test getting firewall statistics"""
    manager = FirewallManager()
    stats = manager.get_stats()
    
    assert "packets_allowed" in stats
    assert "packets_denied" in stats
    assert "rules_count" in stats

