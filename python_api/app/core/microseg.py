"""Micro-segmentation module"""
from typing import Dict, Any, List, Set, Optional, Tuple
from ipaddress import ip_network, ip_address, IPv4Network, IPv4Address
from app.services.logger import FirewallLogger
from app.services.alerting import AlertingService, AlertSeverity


class NetworkSegment:
    """Represents a network segment"""
    
    def __init__(
        self,
        name: str,
        cidr: str,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None
    ):
        self.name = name
        self.network = ip_network(cidr, strict=False)
        self.tags = tags or []
        self.metadata = metadata or {}
    
    def contains(self, ip: str) -> bool:
        """Check if IP belongs to this segment"""
        try:
            addr = ip_address(ip)
            return addr in self.network
        except ValueError:
            return False


class SegmentationPolicy:
    """Represents a segmentation policy"""
    
    def __init__(
        self,
        policy_id: str,
        name: str,
        source_segments: List[str],
        destination_segments: List[str],
        allowed_ports: Optional[List[int]] = None,
        allowed_protocols: Optional[List[str]] = None,
        action: str = "allow"
    ):
        self.policy_id = policy_id
        self.name = name
        self.source_segments = source_segments
        self.destination_segments = destination_segments
        self.allowed_ports = allowed_ports or []
        self.allowed_protocols = allowed_protocols or ["tcp", "udp"]
        self.action = action  # "allow" or "deny"


class MicroSegmentationEngine:
    """Micro-segmentation engine"""
    
    def __init__(self):
        self.segments: Dict[str, NetworkSegment] = {}
        self.policies: Dict[str, SegmentationPolicy] = {}
        self.logger = FirewallLogger()
        self.alerting = AlertingService()
    
    def add_segment(
        self,
        name: str,
        cidr: str,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> NetworkSegment:
        """Add a network segment"""
        segment = NetworkSegment(name, cidr, tags, metadata)
        self.segments[name] = segment
        
        self.logger.log_security_event(
            "segment_added",
            "INFO",
            f"Network segment added: {name} ({cidr})",
            {"segment_name": name, "cidr": cidr}
        )
        
        return segment
    
    def get_segment_for_ip(self, ip: str) -> Optional[str]:
        """Get the segment name for an IP address"""
        for name, segment in self.segments.items():
            if segment.contains(ip):
                return name
        return None
    
    def add_policy(self, policy: SegmentationPolicy) -> None:
        """Add a segmentation policy"""
        self.policies[policy.policy_id] = policy
        
        self.logger.log_security_event(
            "policy_added",
            "INFO",
            f"Segmentation policy added: {policy.name}",
            {
                "policy_id": policy.policy_id,
                "policy_name": policy.name,
                "source_segments": policy.source_segments,
                "destination_segments": policy.destination_segments
            }
        )
    
    def check_policy(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        protocol: str
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if traffic is allowed by segmentation policies.
        Returns (is_allowed, policy_id)
        """
        # Get segments for source and destination
        src_segment = self.get_segment_for_ip(src_ip)
        dst_segment = self.get_segment_for_ip(dst_ip)
        
        # If either IP is not in any segment, apply default policy
        if not src_segment or not dst_segment:
            # Default: deny unknown segments
            return False, None
        
        # Check all policies
        for policy_id, policy in self.policies.items():
            # Check if source segment matches
            if "*" not in policy.source_segments and src_segment not in policy.source_segments:
                continue
            
            # Check if destination segment matches
            if "*" not in policy.destination_segments and dst_segment not in policy.destination_segments:
                continue
            
            # Check port if specified
            if policy.allowed_ports and dst_port not in policy.allowed_ports:
                continue
            
            # Check protocol if specified
            if policy.allowed_protocols and protocol.lower() not in policy.allowed_protocols:
                continue
            
            # Policy matches
            if policy.action == "allow":
                return True, policy_id
            else:
                # Explicit deny
                self.logger.log_security_event(
                    "segmentation_denied",
                    "MEDIUM",
                    f"Traffic denied by segmentation policy: {policy.name}",
                    {
                        "policy_id": policy_id,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_segment": src_segment,
                        "dst_segment": dst_segment,
                        "dst_port": dst_port,
                        "protocol": protocol
                    }
                )
                return False, policy_id
        
        # No matching policy - default deny
        self.logger.log_security_event(
            "segmentation_denied",
            "MEDIUM",
            f"No policy matches for traffic: {src_segment} -> {dst_segment}",
            {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_segment": src_segment,
                "dst_segment": dst_segment,
                "dst_port": dst_port,
                "protocol": protocol
            }
        )
        
        return False, None
    
    def remove_segment(self, name: str) -> bool:
        """Remove a network segment"""
        if name in self.segments:
            del self.segments[name]
            
            # Remove policies that reference this segment
            policies_to_remove = [
                pid for pid, policy in self.policies.items()
                if name in policy.source_segments or name in policy.destination_segments
            ]
            for pid in policies_to_remove:
                del self.policies[pid]
            
            self.logger.log_security_event(
                "segment_removed",
                "INFO",
                f"Network segment removed: {name}",
                {"segment_name": name}
            )
            
            return True
        return False
    
    def remove_policy(self, policy_id: str) -> bool:
        """Remove a segmentation policy"""
        if policy_id in self.policies:
            policy = self.policies[policy_id]
            del self.policies[policy_id]
            
            self.logger.log_security_event(
                "policy_removed",
                "INFO",
                f"Segmentation policy removed: {policy.name}",
                {"policy_id": policy_id}
            )
            
            return True
        return False
    
    def get_segments(self) -> Dict[str, NetworkSegment]:
        """Get all segments"""
        return self.segments.copy()
    
    def get_policies(self) -> Dict[str, SegmentationPolicy]:
        """Get all policies"""
        return self.policies.copy()
    
    def get_segment_info(self, name: str) -> Optional[Dict[str, Any]]:
        """Get information about a segment"""
        segment = self.segments.get(name)
        if not segment:
            return None
        
        return {
            "name": segment.name,
            "cidr": str(segment.network),
            "tags": segment.tags,
            "metadata": segment.metadata
        }

