"""Agent tools for the LangGraph firewall agent."""

from typing import Optional
from langchain_core.tools import tool
from .state import ThreatFeatures


@tool
def check_whitelist(ip: str) -> bool:
    """Check if an IP address is on the whitelist (trusted, never block)."""
    # In production, this would query the Rust firewall's whitelist
    protected = {"127.0.0.1", "::1", "169.254.169.254"}
    return ip in protected


@tool
def lookup_reputation(ip: str) -> str:
    """Look up the reputation of an IP address from threat intelligence feeds."""
    # Placeholder - integrate with AbuseIPDB, Spamhaus, etc.
    return f"Reputation check for {ip}: no known threats in local cache"


@tool
def classify_threat(features_json: str) -> str:
    """Classify network packet features and return a threat verdict as JSON."""
    # This tool delegates to the LLM - the actual logic is in the LLM node
    return features_json


@tool
def suggest_action(severity: str, confidence: float) -> str:
    """Suggest a firewall action based on severity and confidence."""
    if severity == "critical" and confidence > 0.8:
        return "block"
    if severity == "high" and confidence > 0.7:
        return "block"
    if severity == "medium" and confidence > 0.6:
        return "rate_limit"
    return "alert"
