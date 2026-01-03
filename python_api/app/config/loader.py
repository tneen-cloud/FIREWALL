"""Configuration loader for firewall system"""
import yaml
import os
from typing import Dict, Any, Optional
from pathlib import Path


class ConfigLoader:
    """Loads and manages firewall configuration"""
    
    def __init__(self, config_dir: str = "config"):
        self.config_dir = Path(config_dir)
        self._config: Dict[str, Any] = {}
        self._rules: list = []
        self._policies: Dict[str, Any] = {}
    
    def load_config(self, config_file: str = "firewall.yaml") -> Dict[str, Any]:
        """Load main firewall configuration"""
        config_path = self.config_dir / config_file
        if not config_path.exists():
            raise FileNotFoundError(f"Configuration file not found: {config_path}")
        
        with open(config_path, 'r') as f:
            self._config = yaml.safe_load(f) or {}
        
        return self._config
    
    def load_rules(self, rules_file: str = "rules.yaml") -> list:
        """Load firewall rules"""
        rules_path = self.config_dir / rules_file
        if not rules_path.exists():
            return []
        
        with open(rules_path, 'r') as f:
            self._rules = yaml.safe_load(f) or []
        
        return self._rules
    
    def load_policies(self, policies_file: str = "policies.yaml") -> Dict[str, Any]:
        """Load micro-segmentation policies"""
        policies_path = self.config_dir / policies_file
        if not policies_path.exists():
            return {}
        
        with open(policies_path, 'r') as f:
            self._policies = yaml.safe_load(f) or {}
        
        return self._policies
    
    def save_rules(self, rules: list, rules_file: str = "rules.yaml") -> None:
        """Save firewall rules to file"""
        import os
        rules_path = self.config_dir / rules_file
        # Create directory if it doesn't exist
        os.makedirs(self.config_dir, exist_ok=True)
        with open(rules_path, 'w') as f:
            yaml.dump(rules, f, default_flow_style=False, sort_keys=False)
        self._rules = rules
    
    def save_policies(self, policies: Dict[str, Any], policies_file: str = "policies.yaml") -> None:
        """Save policies to file"""
        policies_path = self.config_dir / policies_file
        with open(policies_path, 'w') as f:
            yaml.dump(policies, f, default_flow_style=False, sort_keys=False)
        self._policies = policies
    
    def get_config(self) -> Dict[str, Any]:
        """Get current configuration"""
        return self._config
    
    def get_rules(self) -> list:
        """Get current rules"""
        return self._rules
    
    def get_policies(self) -> Dict[str, Any]:
        """Get current policies"""
        return self._policies

