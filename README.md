# Advanced Defensive Firewall System

A modern, modular firewall system with stateful packet inspection, Layer 7 filtering, Zero-Trust principles, and Web Application Firewall capabilities.

## Architecture Overview

The firewall system consists of two main components:

1. **Rust Packet Processing Engine** (`rust_engine/`): High-performance packet capture, parsing, and stateful inspection
2. **Python FastAPI Backend** (`python_api/`): REST API, rule management, logging, and alerting

### System Flow

```
Network Traffic → Rust Engine (Packet Capture) → Stateful Inspection → 
Layer 7 Filtering → Rule Engine → Decision (Allow/Deny) → 
Logging/Alerting → Python API (Management)
```

## Features

- **Stateful Packet Inspection**: Tracks connection state and maintains session tables
- **Layer 7 Application Filtering**: Deep packet inspection for application protocols
- **Rule-Based Traffic Control**: IP, port, protocol-based rules with priority
- **Zero-Trust Architecture**: Continuous identity verification and least-privilege access
- **Micro-Segmentation**: Policy-based network segmentation
- **Web Application Firewall (WAF)**: HTTP/HTTPS request filtering and protection
- **Real-Time Logging**: Comprehensive audit trails
- **Alerting System**: Real-time notifications for security events

## Project Structure

```
firewall/
├── rust_engine/          # Rust packet processing engine
│   ├── src/
│   │   ├── main.rs
│   │   ├── packet.rs
│   │   ├── stateful.rs
│   │   ├── layer7.rs
│   │   ├── rules.rs
│   │   └── lib.rs
│   └── Cargo.toml
├── python_api/           # FastAPI backend
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py
│   │   ├── api/
│   │   │   ├── routes.py
│   │   │   └── models.py
│   │   ├── core/
│   │   │   ├── firewall.py
│   │   │   ├── zerotrust.py
│   │   │   ├── microseg.py
│   │   │   └── waf.py
│   │   ├── services/
│   │   │   ├── logger.py
│   │   │   └── alerting.py
│   │   └── config/
│   │       └── loader.py
│   └── requirements.txt
├── config/               # Configuration files
│   ├── firewall.yaml
│   ├── rules.yaml
│   └── policies.yaml
├── examples/             # Example rule sets
│   ├── basic_rules.yaml
│   └── waf_rules.yaml
├── tests/                # Unit tests
│   ├── test_packet.py
│   ├── test_rules.py
│   └── test_waf.py
└── docs/                 # Additional documentation
    └── ARCHITECTURE.md
```

## Installation

### Prerequisites

- Rust (latest stable)
  - **Install from:** https://www.rust-lang.org/tools/install
  - **Quick install:** `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
  - **After installation:** Run `source ~/.cargo/env` or restart your terminal
  - **Verify:** Run `cargo --version` to confirm installation
  - **Alternative (Fedora):** `sudo dnf install rust cargo` (may be older version)
- Python 3.9+
- pip (Python package manager)
  - Fedora/RHEL: `sudo dnf install python3-pip`
  - Ubuntu/Debian: `sudo apt-get install python3-pip`
  - macOS: Usually included with Python
- libpcap-dev (for packet capture)
  - Fedora/RHEL: `sudo dnf install libpcap-devel`
  - Ubuntu/Debian: `sudo apt-get install libpcap-dev`
- Root/Administrator privileges (for packet capture)

### Setup

1. **Install Rust dependencies:**
```bash
cd rust_engine
cargo build --release
```

2. **Install Python dependencies:**
```bash
cd python_api
pip install -r requirements.txt
```

3. **Configure the firewall:**
```bash
cp config/firewall.yaml.example config/firewall.yaml
# Edit firewall.yaml with your settings
```

## Usage

### Starting the Firewall

1. **Start the Rust engine:**
```bash
sudo ./rust_engine/target/release/firewall-engine --config ../config/firewall.yaml
```

2. **Start the Python API:**
```bash
cd python_api
uvicorn app.main:app --host 0.0.0.0 --port 8080
```

### API Endpoints

- `GET /api/v1/status` - Get firewall status
- `GET /api/v1/rules` - List all rules
- `POST /api/v1/rules` - Add a new rule
- `DELETE /api/v1/rules/{rule_id}` - Delete a rule
- `GET /api/v1/logs` - Get firewall logs
- `GET /api/v1/alerts` - Get recent alerts
- `POST /api/v1/policies` - Create a micro-segmentation policy

### Adding Custom Rules

Rules can be added via:
1. **YAML configuration file** (`config/rules.yaml`)
2. **REST API** (`POST /api/v1/rules`)
3. **Python API client**

Example rule:
```yaml
- id: rule_001
  name: "Block SSH from external"
  action: deny
  priority: 100
  conditions:
    protocol: tcp
    dst_port: 22
    src_ip: "!10.0.0.0/8"
  log: true
```

## Module Interaction

1. **Packet Capture** (Rust): Captures packets from network interface
2. **Stateful Inspection** (Rust): Maintains connection state tables
3. **Rule Engine** (Rust): Evaluates rules against packets
4. **Layer 7 Filter** (Rust): Analyzes application-layer protocols
5. **Python API**: Receives decisions, logs events, sends alerts
6. **Zero-Trust Module**: Validates identity and enforces policies
7. **Micro-Segmentation**: Applies network segmentation policies
8. **WAF Module**: Filters HTTP/HTTPS traffic

## Deployment

### Production Deployment

1. **Systemd Service** (Linux):
```bash
sudo cp deploy/firewall.service /etc/systemd/system/
sudo systemctl enable firewall
sudo systemctl start firewall
```

2. **Docker Deployment**:
```bash
docker-compose up -d
```

3. **Kubernetes**:
```bash
kubectl apply -f deploy/k8s/
```

### Security Considerations

- Run Rust engine with minimal privileges
- Use encrypted communication between components
- Secure API endpoints with authentication
- Regular rule updates and security patches
- Monitor logs for suspicious activity

## Testing

Run all tests:
```bash
# Python tests
pytest tests/

# Rust tests
cd rust_engine
cargo test
```

## Configuration

See `docs/CONFIGURATION.md` for detailed configuration options.

## Contributing

1. Follow code style guidelines
2. Add tests for new features
3. Update documentation
4. Submit pull requests

## License

MIT License

## Support

For issues and questions, please open an issue on the project repository.

