"""LangGraph state definition for the AI Firewall agent."""

from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field


class ThreatFeatures(BaseModel):
    """Features extracted from a network packet by the Rust firewall."""
    timestamp: int
    packet_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    packet_size: int
    tcp_flags: int
    ttl: int
    payload_entropy: float
    payload_size: int
    dns_query: Optional[str] = None
    tls_sni: Optional[str] = None
    ja3_fingerprint: Optional[str] = None
    connection_duration_secs: Optional[float] = None
    bytes_transferred: int = 0
    geoip_country: Optional[str] = None
    is_egress: bool = False


class FirewallVerdict(BaseModel):
    """Structured verdict from the LLM agent - must conform to this schema."""
    severity: str = Field(..., pattern="^(low|medium|high|critical)$")
    confidence: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., max_length=500)
    action: str = Field(..., pattern="^(allow|alert|block|rate_limit)$")
    recommended_duration_secs: Optional[int] = Field(None, ge=0, le=86400)

    class Config:
        # Strip any extra fields not in schema (prompt injection protection)
        extra = "forbid"


class AgentState(BaseModel):
    """LangGraph state passed between nodes."""
    features: ThreatFeatures
    heuristic_severity: str = "low"
    heuristic_confidence: float = 0.1
    heuristic_reason: str = ""
    llm_verdict: Optional[FirewallVerdict] = None
    final_severity: str = "low"
    final_confidence: float = 0.1
    final_reason: str = ""
    final_action: str = "alert"
    guardrail_passed: bool = True
    guardrail_messages: List[str] = []
    retry_count: int = 0
    max_retries: int = 3

    class Config:
        extra = "forbid"
