# FWWAI Deployment Guide

## Production Deployment Checklist

### Pre-Deployment

- [] Root/sudo access on target Linux server
- [] `libpcap-dev` and `iptables` installed
- [] NVIDIA NIM API key (`NVIDIA_API_KEY` environment variable)
- [] Network interface identified for monitoring
- [] Audit log directory created (`/var/log/fwwai/`)

### Step 1: System Preparation

```bash
# Install dependencies (Ubuntu/Debian)
sudo apt-get update
sudo apt-get install -y libpcap-dev iptables libnetfilter-queue-dev python3-pip

# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env

# Create audit log directory
sudo mkdir -p /var/log/fwwai
sudo chown $USER:$USER /var/log/fwwai
```

### Step 2: Build FWWAI

```bash
cd /home/enky-yy/code/firewall/fwwai
cargo build --release
```

### Step 3: Install iptables NFQUEUE Rules

```bash
sudo bash scripts/setup_iptables.sh
# Verify: iptables -L FWWAI -n -v
```

### Step 4: Configure

Edit `config/default.yaml` or use CLI:

```bash
# Set NVIDIA model
fwwai config set llm.model llama-3.1-nemotron-70b

# Set minimum block severity
fwwai config set detection.default_severity medium

# Enable dry-run for initial testing
fwwai config set safety.dry_run_default true

# Enable fail-closed (block when agent unreachable)
fwwai config set safety.fail_closed true

# Require confirmation for critical threats
fwwai config set safety.require_confirmation_critical true
```

### Step 5: Start Python Agent

```bash
export NVIDIA_API_KEY="your-api-key-here"
cd python-agent
pip install -e .
nohup python -m server > /var/log/fwwai/agent.log 2>&1 &
echo $! > /var/log/fwwai/agent.pid
```

Verify the socket is created:
```bash
ls -la /tmp/fwwai_agent.sock
```

### Step 6: Start Firewall

**Initial testing (dry-run - no blocking):**
```bash
sudo ./target/release/fwwai start --dry-run --severity medium
```

**Production (live blocking):**
```bash
sudo ./target/release/fwwai start --severity high
```

### Step 7: Verify Operation

```bash
# Check firewall status
fwwai status

# View recent audit logs
fwwai logs --tail 20

# Launch TUI dashboard
fwwai tui

# Verify iptables rules
sudo iptables -L FWWAI -n -v --line-numbers
```

## Systemd Service (Optional)

Create `/etc/systemd/system/fwwai-agent.service`:

```ini
[Unit]
Description=FWWAI AI Firewall Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/home/enky-yy/code/firewall/fwwai/python-agent
Environment=NVIDIA_API_KEY=your-api-key
ExecStart=/usr/bin/python -m server
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable fwwai-agent
sudo systemctl start fwwai-agent
```

## Upgrading

```bash
# Stop firewall
sudo ./target/release/fwwai stop

# Rebuild
cd /home/enky-yy/code/firewall/fwwai
cargo build --release

# Restart
sudo ./target/release/fwwai start --severity high
```

## Uninstalling

```bash
# Stop firewall
sudo ./target/release/fwwai stop

# Flush iptables rules
sudo iptables -F FWWAI
sudo iptables -X FWWAI
sudo iptables -D INPUT -j FWWAI 2>/dev/null || true
sudo iptables -D FORWARD -j FWWAI 2>/dev/null || true
sudo iptables -D OUTPUT -j FWWAI 2>/dev/null || true

# Remove agent socket
rm -f /tmp/fwwai_agent.sock
```

## Performance Tuning

| Setting | Default | Recommendation |
|---------|---------|----------------|
| `safety.max_llm_calls_per_sec` | 10 | Increase to 50 for high-traffic servers |
| `detection.confidence_threshold` | 0.8 | Lower to 0.6 for more aggressive detection |
| `detection.enable_llm` | true | Set false to disable LLM (heuristics only) |
| `network.nfqueue_num` | 1 | Change if conflicts with other NFQUEUE users |
| `pcap snaplen` | 65535 | Reduce to 2000 for header-only inspection |

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `Permission denied` on iptables | Run as root or with `CAP_NET_ADMIN` |
| `No such file or directory` on socket | Start the Python agent first |
| `LLM classification failed` | Check `NVIDIA_API_KEY` and network connectivity |
| `Circuit breaker OPEN` | LLM is failing; check agent logs at `/var/log/fwwai/agent.log` |
| Packets not captured | Verify interface is up and in promiscuous mode |
| High CPU usage | Reduce `max_llm_calls_per_sec` or disable LLM |
