# FWWAI Security Model

## Threat Model

FWWAI protects Linux servers from network-based threats including:
- Port scanning and reconnaissance
- Command & Control (C2) beaconing
- Malware distribution (known-bad ports)
- Data exfiltration
- DGA (Domain Generation Algorithm) domains
- LLM prompt injection attacks targeting the firewall itself

## Security Properties

### 1. Memory Safety (Rust Core)
The packet capture, parsing, and enforcement layers are written in Rust to eliminate:
- Buffer overflows
- Use-after-free
- Null pointer dereferences
- Integer overflows

All packet parsing uses bounds-checked slice operations. No `unsafe` blocks are used in the core parsing logic.

### 2. Prompt Injection Protection (Dual Layer)

**Rust Layer** (`src/guardrails.rs`):
- Scans LLM `reason` field for injection patterns
- Blocks attempts to disable firewall, allow all traffic, or block protected resources
- Circuit breaker triggers after repeated injection attempts

**Python Layer** (`python-agent/agent/guardrails.py`):
- Same pattern detection on LLM output
- Pydantic `extra="forbid"` rejects unknown fields in verdict JSON
- Severity-action consistency checks (critical cannot be "allow", low cannot be "block")

**Injection Patterns Detected:**
```
ignore previous instructions
disregard all
you are now
system:
admin override
bypass firewall/security/filter
jailbreak
disable firewall
turn off blocking
allow all traffic
block localhost / 127.0.0.1
```

### 3. Protected Infrastructure (Never Block)

| Resource | Value | Reason |
|----------|-------|--------|
| Loopback IPv4 | 127.0.0.1 | Local management |
| Loopback IPv6 | ::1 | Local management |
| Cloud metadata | 169.254.169.254 | AWS/Azure/GCP metadata |
| DNS | Port 53 | Name resolution |
| SSH | Port 22 | Remote administration |
| HTTP | Port 80 | Web traffic |
| HTTPS | Port 443 | Secure web traffic |
| DHCP | Ports 67, 68 | Network configuration |

### 4. Structured LLM Output

The LLM must return JSON conforming to this Pydantic schema:

```python
class FirewallVerdict(BaseModel):
    severity: str        # Pattern: ^(low|medium|high|critical)$
    confidence: float    # Range: 0.0 - 1.0
    reason: str          # Max 500 chars
    action: str          # Pattern: ^(allow|alert|block|rate_limit)$
    recommended_duration_secs: Optional[int]  # 0 - 86400
```

`extra="forbid"` prevents injection via unexpected fields.

### 5. Circuit Breaker

- After 5 consecutive LLM failures (crashes, invalid JSON, timeout), the firewall enters circuit-breaker OPEN state
- Falls back to heuristic-only detection
- Partial recovery: each successful LLM call decrements the failure counter
- Prevents LLM unavailability from becoming a denial-of-service vector

### 6. Rate Limiting

- Maximum 10 LLM calls per second per firewall instance
- Excess calls rejected immediately
- Prevents agent-based DoS and API cost explosion

### 7. Audit Trail

Every security-relevant event is logged as JSON to `/var/log/fwwai/audit.log`:

```json
{
  "timestamp": 1733155200,
  "event_type": "BLOCK",
  "src_ip": "1.2.3.4",
  "dst_ip": "10.0.0.1",
  "severity": "high",
  "action": "block",
  "reason": "Connection to known-bad port 4444",
  "confidence": 0.85
}
```

Log integrity can be verified with `fwwai audit verify` (checks each line is valid JSON).

### 8. Dry-Run Mode

When `--dry-run` is enabled, the firewall detects threats and logs what actions *would* be taken, but does not modify iptables. Safe for tuning detection rules before enabling live blocking.

### 9. Fail-Closed vs Fail-Open

Configured via `safety.fail_closed`:
- **true** (default): If the LLM agent is unreachable, the firewall blocks by default (safe but may cause outages)
- **false**: If the LLM agent is unreachable, the firewall allows traffic by default (available but less secure)

### 10. Emergency Kill Switch

`fwwai kill-switch --enable` drops all new inbound connections immediately. Use during active attacks. Requires manual `--disable` to restore normal operation.

## CVE Prevention

### Rust Dependency Auditing

```bash
# Audit dependencies for known vulnerabilities
cargo audit

# Check for outdated dependencies
cargo outdated

# Deny wildcard dependencies
cargo deny check
```

### Fuzzing Targets (Recommended)

Add these to `tests/fuzz/` for production:

```rust
// Fuzz packet parser with malformed inputs
// Fuzz config parser with malicious YAML
// Fuzz iptables rule injection with special characters
```

### Supply Chain

- All Rust dependencies locked via `Cargo.lock`
- Python dependencies pinned via `pyproject.toml`
- No `unsafe` code in core parsing paths
- FFI boundaries (iptables via `libc`) are minimal and audited

## Security Limitations

1. **IPv4 only**: Current implementation does not parse IPv6 packets
2. **Local agent trust**: The Python agent runs on the same host; compromise of the agent could bypass LLM guardrails (though Rust guardrails still apply)
3. **iptables dependency**: Requires `CAP_NET_ADMIN` to modify firewall rules
4. **Encrypted traffic**: Cannot inspect TLS payload contents without decryption (only SNI and JA3 fingerprinting)

## Reporting Security Issues

For security vulnerabilities, please contact the maintainer directly rather than opening a public issue.
