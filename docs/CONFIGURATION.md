# Configuration Guide

This document provides detailed information about configuring the Advanced Defensive Firewall System.

## Configuration Files

The firewall system uses YAML configuration files located in the `config/` directory:

- `firewall.yaml` - Main firewall configuration
- `rules.yaml` - Firewall rules
- `policies.yaml` - Micro-segmentation policies

## Main Configuration (firewall.yaml)

### Network Interface

```yaml
interface: "eth0"  # Network interface to monitor
```

Specify the network interface to capture packets from. Use `ip link show` to list available interfaces.

### Timeouts

```yaml
timeouts:
  tcp: 300000    # TCP connection timeout (milliseconds)
  udp: 60000     # UDP connection timeout (milliseconds)
  icmp: 30000    # ICMP timeout (milliseconds)
```

Configure timeouts for different protocols. Connections older than these timeouts are removed from the state table.

### Connection Limits

```yaml
max_connections: 10000  # Maximum concurrent connections to track
```

Set the maximum number of connections to track simultaneously. When exceeded, oldest connections are evicted.

### Logging

```yaml
logging:
  level: "INFO"           # Log level: DEBUG, INFO, WARNING, ERROR
  directory: "logs"       # Log directory
  max_file_size: "10MB"   # Maximum log file size before rotation
  retention_days: 7       # Days to retain log files
```

### Alerting

```yaml
alerting:
  enabled: true
  channels:
    - type: "console"      # Console output
    - type: "email"        # Email alerts
      smtp_server: "smtp.example.com"
      smtp_port: 587
      from_email: "firewall@example.com"
      to_emails: ["admin@example.com"]
    - type: "webhook"      # Webhook (Slack, Discord, etc.)
      url: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
```

## Firewall Rules (rules.yaml)

Rules are evaluated in priority order (highest priority first). The first matching rule determines the action.

### Rule Structure

```yaml
- id: "rule_001"              # Unique rule identifier
  name: "Rule Name"           # Human-readable name
  action: allow               # Action: allow, deny, or log
  priority: 100               # Priority (higher = evaluated first)
  conditions:                 # Matching conditions
    protocol: tcp             # Protocol: tcp, udp, icmp, or any
    src_ip: "192.168.1.0/24"  # Source IP (CIDR, IP, or any)
    dst_ip: "10.0.0.1"        # Destination IP
    src_port: "any"           # Source port (port, range, or any)
    dst_port: "80,443"        # Destination port(s)
    layer7:                    # Layer 7 conditions (optional)
      protocol: http
      pattern: ".*admin.*"    # Regex pattern
      detect_sql_injection: true
      detect_xss: true
  log: true                   # Log matching packets
  enabled: true               # Enable/disable rule
```

### IP Address Matching

- Single IP: `"192.168.1.1"`
- CIDR notation: `"192.168.1.0/24"`
- Negation: `"!192.168.1.0/24"` (exclude this network)
- Any: `"any"`

### Port Matching

- Single port: `"80"`
- Multiple ports: `"80,443,8080"`
- Port range: `"1000-2000"`
- Negation: `"!22"` (exclude this port)
- Any: `"any"`

### Protocol Matching

- `tcp` - TCP protocol
- `udp` - UDP protocol
- `icmp` - ICMP protocol
- `any` - Any protocol

### Layer 7 Conditions

Layer 7 conditions apply to application-layer protocols:

```yaml
layer7:
  protocol: http              # http, https, dns, ftp, smtp
  pattern: ".*admin.*"        # Regex pattern to match
  detect_sql_injection: true  # Enable SQL injection detection
  detect_xss: true           # Enable XSS detection
```

### Example Rules

#### Allow HTTP/HTTPS

```yaml
- id: "allow_web"
  name: "Allow Web Traffic"
  action: allow
  priority: 100
  conditions:
    protocol: tcp
    dst_port: "80,443"
  log: false
  enabled: true
```

#### Block SSH from External

```yaml
- id: "block_ssh_external"
  name: "Block SSH from External"
  action: deny
  priority: 200
  conditions:
    protocol: tcp
    dst_port: 22
    src_ip: "!10.0.0.0/8"
  log: true
  enabled: true
```

#### Block SQL Injection

```yaml
- id: "block_sql_injection"
  name: "Block SQL Injection"
  action: deny
  priority: 300
  conditions:
    protocol: tcp
    layer7:
      protocol: http
      detect_sql_injection: true
  log: true
  enabled: true
```

## Micro-Segmentation Policies (policies.yaml)

### Segments

Define network segments:

```yaml
segments:
  - name: "web_tier"
    cidr: "10.0.1.0/24"
    tags: ["web", "public"]
    metadata:
      description: "Web server tier"
      environment: "production"
```

### Policies

Define segmentation policies:

```yaml
policies:
  - policy_id: "policy_001"
    name: "Web to App Tier"
    source_segments: ["web_tier"]
    destination_segments: ["app_tier"]
    allowed_ports: [8080, 8443]
    allowed_protocols: ["tcp"]
    action: allow
```

Policy fields:
- `source_segments` - Source network segments (use `["*"]` for all)
- `destination_segments` - Destination network segments (use `["*"]` for all)
- `allowed_ports` - Allowed destination ports (empty = all ports)
- `allowed_protocols` - Allowed protocols (tcp, udp, icmp)
- `action` - `allow` or `deny`

## Zero-Trust Configuration

Zero-Trust settings in `firewall.yaml`:

```yaml
zerotrust:
  enabled: true
  verification_interval_minutes: 5    # Re-verification interval
  token_max_age_minutes: 60           # Maximum token age
  enable_anomaly_detection: true      # Enable anomaly detection
```

## WAF Configuration

WAF settings in `firewall.yaml`:

```yaml
waf:
  enabled: true
  rate_limit:
    max_requests: 100        # Max requests per window
    window_seconds: 60       # Time window in seconds
```

## Local Networks

Define local networks for determining inbound/outbound traffic:

```yaml
local_networks:
  - "10.0.0.0/8"
  - "172.16.0.0/12"
  - "192.168.0.0/16"
  - "127.0.0.0/8"
```

## Best Practices

1. **Rule Priority**: Use high priorities (1000+) for allow rules, medium (100-999) for specific deny rules, and low (0-99) for default deny.

2. **Logging**: Enable logging for deny rules to track blocked traffic. Disable for high-volume allow rules to reduce log size.

3. **Layer 7 Rules**: Use Layer 7 rules sparingly as they require more processing. Focus on high-risk paths.

4. **Segmentation**: Start with broad segments and refine based on traffic patterns.

5. **Testing**: Test rules in a non-production environment first. Use low-priority test rules initially.

6. **Documentation**: Document complex rules with clear names and comments.

7. **Regular Updates**: Review and update rules regularly based on threat intelligence and traffic patterns.

## Configuration Validation

The system validates configuration files on startup. Common errors:

- Invalid YAML syntax
- Missing required fields
- Invalid IP addresses or CIDR notation
- Invalid port numbers or ranges
- Circular policy references

## Runtime Configuration Updates

Rules and policies can be updated via the REST API without restarting the firewall:

```bash
# Add a rule
curl -X POST http://localhost:8080/api/v1/rules \
  -H "Content-Type: application/json" \
  -d '{
    "id": "new_rule",
    "name": "New Rule",
    "action": "allow",
    "priority": 100,
    "conditions": {"protocol": "tcp", "dst_port": "8080"},
    "log": true
  }'
```

Changes are automatically persisted to configuration files.

