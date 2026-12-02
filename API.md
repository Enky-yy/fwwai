# AIFW API Reference

## CLI Interface

### Global Options

```
aifw <COMMAND>
```

### Commands

#### `aifw start`

Start the firewall engine with packet inspection and AI detection.

```
aifw start [OPTIONS]

Options:
  --dry-run              Detect but do not block (default: false)
  --severity <LEVEL>     Min severity to auto-block: low|medium|high|critical (default: medium)
  --interface <IFACE>    Network interface to monitor (default: all)
```

#### `aifw stop`

Stop the firewall engine and flush NFQUEUE rules.

```
aifw stop
```

#### `aifw status`

Show current firewall status.

```
aifw status
```

#### `aifw whitelist`

Manage trusted IPs that are never blocked.

```
aifw whitelist add <IP> [--comment <TEXT>]
aifw whitelist remove <IP>
aifw whitelist list
```

#### `aifw blacklist`

Manually block IPs.

```
aifw blacklist add <IP> [--comment <TEXT>] [--duration <DURATION>]
aifw blacklist remove <IP>
aifw blacklist list
```

#### `aifw logs`

View audit logs.

```
aifw logs [--follow] [--tail <N>]

Options:
  --follow   Follow new log entries in real-time
  --tail     Number of recent entries to show (default: 50)
```

#### `aifw tui`

Launch the terminal UI dashboard.

```
aifw tui
```

#### `aifw kill-switch`

Emergency kill switch - drop all new inbound connections.

```
aifw kill-switch --enable|--disable
```

#### `aifw config`

Manage configuration.

```
aifw config set <KEY> <VALUE>
aifw config get <KEY>
aifw config show
```

Supported keys:
- `llm.model` - NVIDIA model name (default: llama-3.1-nemotron-70b)
- `detection.default_severity` - Min block severity (default: medium)
- `detection.confidence_threshold` - Min confidence for action (default: 0.8)
- `safety.fail_closed` - Block when agent unreachable (default: true)
- `safety.dry_run_default` - Default to dry-run mode (default: true)
- `safety.require_confirmation_critical` - Confirm critical blocks (default: true)

#### `aifw audit`

Manage audit log.

```
aifw audit export <PATH>
aifw audit clear
aifw audit verify
```

---

## Unix Socket Protocol (Rust ↔ Python)

### Socket Path
```
/tmp/aifw_agent.sock
```

### Protocol
Length-delimited JSON over Unix domain stream socket.

**Client (Rust) → Server (Python):**
```
[4-byte big-endian length][JSON payload]
```

**Request payload:**
```json
{
  "features": {
    "timestamp": 1733155200,
    "packet_id": 12345,
    "src_ip": "1.2.3.4",
    "dst_ip": "10.0.0.1",
    "src_port": 49152,
    "dst_port": 443,
    "protocol": 6,
    "packet_size": 1500,
    "tcp_flags": 2,
    "ttl": 64,
    "payload_entropy": 4.5,
    "payload_size": 1480,
    "dns_query": null,
    "tls_sni": null,
    "ja3_fingerprint": null,
    "connection_duration_secs": null,
    "bytes_transferred": 1480,
    "geoip_country": null,
    "is_egress": false
  }
}
```

**Server → Client response:**
```json
{
  "verdict": {
    "severity": "high",
    "confidence": 0.85,
    "reason": "Connection to known-bad port",
    "action": "block",
    "recommended_duration_secs": 3600
  },
  "guardrail_passed": true,
  "guardrail_messages": []
}
```

---

## Audit Log Format

Each line is a valid JSON object:

```json
{
  "timestamp": 1733155200,
  "event_type": "BLOCK|ALERT|RATE_LIMIT|ALLOW",
  "src_ip": "1.2.3.4",
  "dst_ip": "10.0.0.1",
  "severity": "low|medium|high|critical",
  "action": "block|alert|rate_limit|allow",
  "reason": "Human-readable reason",
  "confidence": 0.85
}
```

---

## Configuration Schema (`config/default.yaml`)

```yaml
llm:
  provider: "nvidia"
  model: "llama-3.1-nemotron-70b"
  base_url: "https://integrate.api.nvidia.com/v1"
  api_key_env: "NVIDIA_API_KEY"
  temperature: 0.1
  max_tokens: 512
  timeout_secs: 30

detection:
  default_severity: "medium"
  confidence_threshold: 0.8
  enable_heuristics: true
  enable_ml: false
  enable_llm: true
  geoip_enabled: true
  geoip_db_path: null

network:
  interface: null
  nfqueue_num: 1
  egress_filtering: true
  ingress_filtering: true

safety:
  fail_closed: true
  circuit_breaker_threshold: 5
  require_confirmation_critical: true
  max_llm_calls_per_sec: 10
  dry_run_default: true

audit:
  log_path: "/var/log/aifw/audit.log"
  max_size_mb: 100
  rotate: true
```

---

## Error Codes

| Code | Meaning |
|------|---------|
| E0026 | Pattern match error (guardrail variant) |
| E0027 | Missing pattern field |
| E0061 | Wrong argument count |
| E0063 | Missing struct field |
| E0277 | Missing trait bound (serde) |
| E0308 | Type mismatch |
| E0369 | Missing operator implementation |
| E0433 | Unresolved module/crate |
| E0596 | Immutable borrow as mutable |
| E0599 | Method not found |
