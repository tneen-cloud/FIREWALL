.PHONY: help build-rust build-python test clean run-api run-engine install detect-interface

help:
	@echo "Available targets:"
	@echo "  build-rust       - Build Rust packet processing engine"
	@echo "  build-python     - Install Python dependencies"
	@echo "  test             - Run all tests"
	@echo "  run-api          - Run Python FastAPI server"
	@echo "  run-engine       - Run Rust packet engine (auto-builds if needed, requires sudo)"
	@echo "  detect-interface - Show available network interfaces"
	@echo "  test-firewall    - Run firewall functionality tests"
	@echo "  clean            - Clean build artifacts"
	@echo "  install          - Install all dependencies"

detect-interface:
	@echo "Available network interfaces:"
	@ip link show | grep -E "^[0-9]+:" | awk -F': ' '{print "  - " $$2}' | grep -v "lo" || echo "  (none found)"
	@echo ""
	@echo "Current interface in config:"
	@grep "^interface:" config/firewall.yaml 2>/dev/null || echo "  (not found in config)"
	@echo ""
	@echo "To update the interface, edit config/firewall.yaml"

build-rust:
	@echo "Building Rust packet processing engine..."
	@if ! command -v cargo > /dev/null 2>&1; then \
		echo "Error: Rust/Cargo not found. Please install Rust:"; \
		echo "  Visit: https://www.rust-lang.org/tools/install"; \
		echo "  Or run: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; \
		echo "  After installation, run: source ~/.cargo/env"; \
		exit 1; \
	fi
	@echo "Checking for libpcap development libraries..."
	@if ! (pkg-config --exists libpcap 2>/dev/null || rpm -q libpcap-devel >/dev/null 2>&1 || dpkg -l | grep -q libpcap-dev 2>/dev/null); then \
		echo "Warning: libpcap development libraries not found."; \
		echo "  Fedora/RHEL: sudo dnf install libpcap-devel"; \
		echo "  Ubuntu/Debian: sudo apt-get install libpcap-dev"; \
		echo "  Attempting build anyway..."; \
	fi
	@cd rust_engine && cargo build --release || ( \
		echo ""; \
		echo "Build failed. If you see 'cannot find -lpcap', install libpcap:"; \
		echo "  Fedora/RHEL: sudo dnf install libpcap-devel"; \
		echo "  Ubuntu/Debian: sudo apt-get install libpcap-dev"; \
		exit 1 \
	)

build-python:
	@echo "Installing Python dependencies..."
	@if command -v pip3 > /dev/null 2>&1; then \
		cd python_api && pip3 install --upgrade pip setuptools wheel && \
		pip3 install --prefer-binary -r requirements.txt; \
	elif python3 -m pip --version > /dev/null 2>&1; then \
		cd python_api && python3 -m pip install --upgrade pip setuptools wheel && \
		python3 -m pip install --prefer-binary -r requirements.txt; \
	else \
		echo "Error: pip not found. Please install pip:"; \
		echo "  Fedora/RHEL: sudo dnf install python3-pip"; \
		echo "  Ubuntu/Debian: sudo apt-get install python3-pip"; \
		exit 1; \
	fi

test:
	@echo "Running Python tests..."
	@PYTHONPATH=python_api pytest tests/ -v
	@echo ""
	@echo "Running Rust tests..."
	@cd rust_engine && cargo test

run-api:
	cd python_api && uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload

run-engine:
	@if [ ! -f ./rust_engine/target/release/firewall-engine ]; then \
		echo "Rust engine not built. Building now..."; \
		$(MAKE) build-rust || exit 1; \
	fi
	@if [ ! -f config/firewall.yaml ]; then \
		echo "Error: config/firewall.yaml not found in current directory"; \
		echo "Current directory: $$(pwd)"; \
		exit 1; \
	fi
	@echo "Starting firewall engine (requires sudo)..."
	@FW_DIR=$$(pwd); \
	ENGINE_BIN="$$FW_DIR/rust_engine/target/release/firewall-engine"; \
	CONFIG_FILE="$$FW_DIR/config/firewall.yaml"; \
	echo "Using binary: $$ENGINE_BIN"; \
	echo "Using config: $$CONFIG_FILE"; \
	echo ""; \
	echo "To run manually:"; \
	echo "  sudo \"$$ENGINE_BIN\" \"$$CONFIG_FILE\""; \
	echo ""; \
	sudo "$$ENGINE_BIN" "$$CONFIG_FILE"

test-firewall:
	@./test_firewall.sh

clean:
	cd rust_engine && cargo clean
	find . -type d -name __pycache__ -exec rm -r {} +
	find . -type f -name "*.pyc" -delete

install: build-python build-rust
	@echo "Installation complete!"

