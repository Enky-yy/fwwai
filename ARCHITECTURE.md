# FWWAI Architecture

## Overview

FWWAI is a dual-language AI firewall designed for Linux servers. The Rust core handles
memory-safe packet capture, feature extraction, and iptables rule enforcement. The Python
agent provides LLM-powered agentic threat classification via LangChain/LangGraph with NVIDIA
Nemotron models.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         CLI CONTROL LAYER                                   │
│  fwwai start | stop | status | whitelist | blacklist | logs | tui | kill     │
│  config | audit                                                       │
└──────────────────┬──────────────────────────────────────────────────────────┘
                   │
┌──────────────────▼──────────────────────────────────────────────────────────┐
│                    RUST FIREWALL CORE                                       │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐   │
│  │  libpcap    │──▶│  Feature    │──▶│ Detection   │──▶│ Guardrails    │   │
│  │  (capture)  │  │ Extraction  │  │ Engine      │  │ (safety)        │   │
│  └─────────────┘  └─────────────┘  └─────────────┘  └────────┬────────┘   │
│                                                               │            │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐           ▼            │
│  │ iptables    │◀──│  Bridge     │◀──│ Ensemble    │◀──│ Action        │   │
│  │ (enforcement│  │ (Unix socket│  │ Scoring     │     │ Execution     │   │
│  └─────────────┘  └─────────────┘  └─────────────┘     └─────────────────┘   │
└──────────────────┬──────────────────────────────────────────────────────────┘
                   │ (Unix Domain Socket: /tmp/fwwai_agent.sock)
┌──────────────────▼──────────────────────────────────────────────────────────┐
│                    PYTHON AGENT (LangChain + LangGraph)                     │
│  ┌─────────────────────────────────────────────────────────────────────┐    │
│  │  LangGraph StateGraph                                               │    │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐            │    │
│  │  │ validate │───▶│ LLM      │───▶│ guard  │───▶│ final  │            │    │
│  │  │ input    │    │ classify │    │ rails  │    │ decide │            │    │
│  │  └──────────┘    └──────────┘    └──────────┘    └──────────┘            │    │
│  │  LLM: NVIDIA Nemotron (llama-3.1-nemotron-70b) via NIM API             │    │
│  │  Output: Strict JSON (Pydantic, extra="forbid")                        │    │
│  └─────────────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Module Breakdown

### Rust Core (`src/`)

| Module | File | Responsibility |
|--------|------|----------------|
| CLI | `main.rs`, `cli.rs` | Clap-based CLI with 10 subcommands |
| Config | `config.rs` | YAML config (llm, detection, network, safety, audit) |
| Firewall Engine | `firewall/mod.rs` | State machine, start/stop lifecycle |
| iptables | `firewall/iptables.rs` | NFQUEUE rules, block/rate-limit/whitelist/kill-switch |
| NFQUEUE | `firewall/nfqueue.rs` | Packet processing loop, bridge + guardrails integration |
| Rules | `firewall/rules.rs` | Whitelist/blacklist/kill-switch CLI commands |
| Detection | `detection/mod.rs` | DetectionEngine orchestrator |
| Features | `detection/features.rs` | Packet parsing (IP/TCP/UDP/ICMP, entropy, DNS, TLS, JA3) |
| Heuristics | `detection/heuristics.rs` | Rule-based detection (port scan, DGA, beaconing, etc.) |
| Scoring | `detection/scoring.rs` | Ensemble: heuristic + LLM weighted scoring |
| Bridge | `bridge/mod.rs`, `bridge/protocol.rs` | Unix socket client to Python agent |
| Guardrails | `guardrails.rs` | Prompt injection detection, protected IPs/ports, circuit breaker |
| Audit | `audit.rs` | JSON-lines audit logging |
| TUI | `tui.rs` | Ratatui terminal dashboard |

### Python Agent (`python-agent/`)

| Module | File | Responsibility |
|--------|------|----------------|
| State | `agent/state.py` | Pydantic models: ThreatFeatures, FirewallVerdict, AgentState |
| LLM | `agent/llm.py` | NVIDIA NIM client for Nemotron models |
| Guardrails | `agent/guardrails.py` | Prompt injection detection, protected IP/port validation |
| Tools | `agent/tools.py` | LangChain tools: whitelist, reputation, action suggest |
| Graph | `agent/graph.py` | LangGraph StateGraph with 4 nodes |
| Server | `server.py` | Unix domain socket server (length-delimited JSON) |

## Data Flow

1. **Packet Capture**: libpcap captures TCP/UDP/ICMP packets from the network interface
2. **Feature Extraction**: Parse headers, compute payload entropy, extract DNS/TLS/JA3
3. **Heuristic Detection**: Run rule-based detectors (port scan, DGA, beaconing, etc.)
4. **LLM Classification** (if needed): Send features to Python agent via Unix socket
5. **Ensemble Scoring**: Combine heuristic + LLM verdicts (40% heuristic, 60% LLM)
6. **Guardrails**: Check for prompt injection, protected IPs/ports, confidence thresholds
7. **Action Execution**: Apply iptables rules (allow, alert, block, rate-limit)
8. **Audit Logging**: Write JSON-lines entry to `/var/log/fwwai/audit.log`

## Severity Model

```
Severity    Rank   Auto-Block   Action                    Confirmation
--------    ----   ----------   ------                    ------------
low          1     No           Alert / Log               No
medium       2     Yes*         Rate-limit (30/min)       No
high         3     Yes          Block (10 min)            No
critical     4     Yes**        Block (1 hour)            YES (human-in-loop)

* Only if severity >= min_block_severity config
** Only if require_confirmation_for_critical is false; otherwise alert only
```

## Guardrail Layers

### Layer 1: Input Validation (Rust)
- Packet size bounds checking
- IPv4-only filtering (non-IPv4 dropped)
- Truncated header rejection

### Layer 2: Prompt Injection Detection (Rust + Python)
Patterns detected in LLM output:
- `ignore previous instructions`
- `disregard all`
- `you are now`
- `system:`
- `admin override`
- `bypass firewall/security/filter`
- `jailbreak`
- `disable firewall`
- `turn off blocking`
- `allow all traffic`
- `block localhost / 127.0.0.1`

### Layer 3: Protected Resources (Rust + Python)
- **IPs never blocked**: 127.0.0.1, ::1, 169.254.169.254
- **Ports never blocked**: 53 (DNS), 22 (SSH), 80 (HTTP), 443 (HTTPS), 67/68 (DHCP)

### Layer 4: Structured Output (Python)
- Pydantic `FirewallVerdict` with `extra="forbid"`
- Severity pattern: `^(low\|medium\|high\|critical)$`
- Action pattern: `^(allow\|alert\|block\|rate_limit)$`
- Confidence range: 0.0 - 1.0

### Layer 5: Circuit Breaker (Rust)
- After 5 consecutive LLM failures, fallback to heuristic-only mode
- Partial recovery on each LLM success

### Layer 6: Rate Limiting (Rust)
- Max 10 LLM calls per second
- Excess calls rejected with error

## Safety Properties

1. **Fail-closed configurable**: `safety.fail_closed` controls behavior when agent is unreachable
2. **Dry-run default**: `safety.dry_run_default=true` means detection without blocking by default
3. **Critical confirmation**: `safety.require_confirmation_for_critical=true` blocks auto-blocking critical threats
4. **Protected infrastructure**: localhost, DNS, SSH, HTTP, HTTPS, DHCP never blocked
5. **Audit trail**: Every detection, action, and config change logged to JSON-lines file

## Trust Boundaries

| Boundary | Protection |
|----------|------------|
| Network → Rust | libpcap bounds checking, IPv4 filter, size limits |
| Rust → Python | Length-delimited JSON, structured protocol |
| Python → LLM | System prompt isolation, JSON mode, response_format |
| LLM → Python | Pydantic validation, extra="forbid", prompt injection scan |
| Python → Rust | Guardrail evaluation before action execution |
| Rust → iptables | Comment-tagged rules, whitelist-first ordering |
