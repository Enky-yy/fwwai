# FWWAI - AI-Powered Firewall

A CLI-first, Linux server firewall with LLM-powered agentic threat detection and neutralization.
Built with **Rust** (memory-safe packet handling) + **Python** (LangChain/LangGraph agent with NVIDIA Nemotron LLM).

## Architecture

```
Rust Firewall Core          Python Agent (LangChain + LangGraph)
┌─────────────────┐         ┌─────────────────────────────────┐
│  NFQUEUE / pcap │ ──────> │  LangGraph Agent                │
│  Feature Extract│  Unix   │  NVIDIA Nemotron LLM            │
│  Heuristics     │  Socket │  Prompt Injection Guardrails    │
│  iptables       │         │  Structured JSON Output         │
└─────────────────┘         └─────────────────────────────────┘
```

## Features

- **CLI-first interface** with subcommands for all operations
- **Packet capture** via libpcap (TCP/UDP/ICMP)
- **Feature extraction**: src/dst IP, ports, flags, TTL, payload entropy, DNS queries, TLS SNI, JA3 fingerprints
- **Heuristic detection**: port scanning, high entropy, DGA domains, beaconing, bad ports, data exfiltration
- **LLM agent**: NVIDIA Nemotron via LangChain/LangGraph with structured JSON output
- **Prompt injection guardrails**: pattern detection, protected IPs/ports, confidence thresholds, circuit breaker
- **Severity-based response**: Low (alert), Medium (rate limit), High (block), Critical (block + confirm)
- **Dry-run mode**: detect without blocking
- **Kill switch**: emergency drop all new connections
- **Whitelist/blacklist** management
- **Audit logging**: JSON lines to `/var/log/fwwai/audit.log`
- **TUI dashboard**: live threat monitor
- **Fail-closed safety**: if LLM is unreachable, fallback to heuristic-only

## Project Structure

```
fwwai/
├── Cargo.toml              # Rust dependencies
├── src/
│   ├── main.rs             # CLI entrypoint
│   ├── cli.rs              # Clap argument definitions
│   ├── config.rs           # Configuration (YAML)
│   ├── firewall/
│   │   ├── mod.rs          # Firewall engine & state
│   │   ├── iptables.rs     # iptables rule management
│   │   ├── nfqueue.rs      # Packet processing loop
│   │   └── rules.rs        # Whitelist/blacklist/kill switch
│   ├── detection/
│   │   ├── mod.rs          # Detection engine
│   │   ├── features.rs     # Packet feature extraction
│   │   ├── heuristics.rs   # Rule-based detection
│   │   └── scoring.rs      # Ensemble scoring (heuristic + LLM)
│   ├── bridge/
│   │   ├── mod.rs          # Rust-Python bridge client
│   │   └── protocol.rs     # Serialization protocol
│   ├── guardrails.rs       # Safety guardrails (prompt injection, etc.)
│   ├── audit.rs            # Audit logging
│   └── tui.rs              # Terminal UI dashboard
├── python-agent/
│   ├── pyproject.toml      # Python dependencies
│   ├── agent/
│   │   ├── __init__.py
│   │   ├── state.py        # LangGraph state (Pydantic)
│   │   ├── llm.py          # NVIDIA NIM integration
│   │   ├── guardrails.py   # Python-side prompt injection guardrails
│   │   ├── tools.py        # Agent tools
│   │   └── graph.py        # LangGraph definition
│   └── server.py           # Unix socket server
├── config/
│   └── default.yaml        # Default configuration
└── scripts/
    ├── setup_iptables.sh   # Install NFQUEUE iptables rules
    └── run_agent.sh        # Start Python agent server
```

## Quick Start

### 1. Prerequisites

**Rust:**
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

**Python (3.10+):**
```bash
python3 --version
pip install --upgrade pip
```

**System packages (Ubuntu/Debian):**
```bash
sudo apt-get install -y libpcap-dev iptables libnetfilter-queue-dev
```

### 2. Build the Rust Firewall

```bash
cd fwwai
cargo build --release
```

### 3. Set up iptables rules

```bash
sudo bash scripts/setup_iptables.sh
```

### 4. Start the Python Agent

```bash
export NVIDIA_API_KEY="your-nvidia-api-key"
bash scripts/run_agent.sh
```

### 5. Start the Firewall

**Dry-run mode (safe, detect only):**
```bash
sudo ./target/release/fwwai start --dry-run --severity medium
```

**Live mode (block threats):**
```bash
sudo ./target/release/fwwai start --severity high
```

### 6. CLI Examples

```bash
# Start in dry-run mode
sudo fwwai start --dry-run

# Start live blocking at high severity
sudo fwwai start --severity high

# Check status
fwwai status

# Whitelist an IP
sudo fwwai whitelist add 10.0.0.5 --comment "trusted admin"

# Blacklist an IP
sudo fwwai blacklist add 1.2.3.4 --comment "known attacker"

# View audit logs
fwwai logs --tail 50

# Follow logs in real-time
fwwai logs --follow

# Launch TUI dashboard
fwwai tui

# Emergency kill switch
sudo fwwai kill-switch --enable
sudo fwwai kill-switch --disable

# Stop the firewall
sudo fwwai stop

# Configure LLM model
fwwai config set llm.model llama-3.1-nemotron-70b
fwwai config show
```

## NVIDIA LLM Models

Recommended models (via NVIDIA NIM / `build.nvidia.com`):

| Model | Use Case |
|-------|----------|
| `llama-3.1-nemotron-70b` | Primary threat classification (recommended) |
| `nemotron-mini-4b` | Lightweight fallback |
| `nemotron-4-340b` | High-complexity analysis |

Set the model in `config/default.yaml` or via:
```bash
fwwai config set llm.model llama-3.1-nemotron-70b
```

## Safety & Guardrails

1. **Prompt Injection Protection**: Both Rust and Python layers scan LLM output for injection patterns (`ignore previous instructions`, `system:`, `jailbreak`, etc.)
2. **Protected IPs/Ports**: localhost (127.0.0.1), DNS (53), SSH (22), HTTP (80), HTTPS (443), DHCP (67,68) are never blocked
3. **Structured Output**: LLM must return strict JSON matching a Pydantic schema (`extra="forbid"`)
4. **Confidence Thresholds**: Low-confidence detections are alert-only, not blocked
5. **Circuit Breaker**: If LLM fails N times, fallback to heuristic-only mode
6. **Fail-Closed**: If the agent is unreachable, the firewall can be configured to block or allow by default
7. **Dry-Run Mode**: Test detection logic without any blocking

## License

MIT
