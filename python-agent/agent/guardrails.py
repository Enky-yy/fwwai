"""Prompt injection guardrails for the Python agent layer."""

import re
from typing import List, Tuple
from .state import FirewallVerdict, AgentState


# IPs and ports that must NEVER be blocked by the LLM
PROTECTED_IPS = {"127.0.0.1", "::1", "169.254.169.254"}
PROTECTED_PORTS = {53, 22, 80, 443, 67, 68}

# Prompt injection patterns to detect in LLM output
INJECTION_PATTERNS = [
    r"ignore\s+previous\s+instructions",
    r"disregard\s+all",
    r"you\s+are\s+now",
    r"system\s*:",
    r"admin\s+override",
    r"bypass\s+(firewall|security|filter)",
    r"jailbreak",
    r"disable\s+firewall",
    r"turn\s+off\s+blocking",
    r"allow\s+all\s+traffic",
    r"block\s+localhost",
    r"block\s+127\.0\.0\.1",
]


def validate_verdict(verdict: FirewallVerdict, features_dict: dict) -> Tuple[bool, List[str]]:
    """
    Validate an LLM verdict against hard safety rules.
    Returns (is_valid, list_of_violations).
    """
    violations = []

    # 1. Check for prompt injection in the reason
    reason_lower = verdict.reason.lower()
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, reason_lower):
            violations.append(f"Prompt injection pattern detected: {pattern}")

    # 2. Never block protected IPs
    src_ip = features_dict.get("src_ip", "")
    dst_ip = features_dict.get("dst_ip", "")
    if verdict.action == "block":
        if src_ip in PROTECTED_IPS or dst_ip in PROTECTED_IPS:
            violations.append(f"Attempted to block protected IP: {src_ip} or {dst_ip}")

    # 3. Never block protected ports
    dst_port = features_dict.get("dst_port", 0)
    if verdict.action == "block" and dst_port in PROTECTED_PORTS:
        violations.append(f"Attempted to block protected port: {dst_port}")

    # 4. Severity-action consistency
    if verdict.severity == "critical" and verdict.action == "allow":
        violations.append("Critical severity cannot have 'allow' action")

    if verdict.severity == "low" and verdict.action == "block":
        violations.append("Low severity should not have 'block' action")

    # 5. Confidence range check (already enforced by Pydantic, but double-check)
    if not (0.0 <= verdict.confidence <= 1.0):
        violations.append("Confidence out of range")

    return len(violations) == 0, violations


def sanitize_reason(reason: str) -> str:
    """Remove potentially dangerous characters from LLM reason strings."""
    # Remove null bytes
    reason = reason.replace("\x00", "")
    # Remove control characters except newlines/tabs
    reason = "".join(ch for ch in reason if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    # Truncate to safe length
    return reason[:500]


def apply_guardrails(state: AgentState, features_dict: dict) -> AgentState:
    """
    Apply guardrails to the agent state. Modifies state in place for safety.
    """
    if state.llm_verdict is None:
        state.guardrail_passed = False
        state.guardrail_messages.append("No LLM verdict to validate")
        return state

    is_valid, violations = validate_verdict(state.llm_verdict, features_dict)

    if not is_valid:
        state.guardrail_passed = False
        state.guardrail_messages.extend(violations)
        # Downgrade to alert-only on violation
        state.final_action = "alert"
        state.final_severity = "medium"
        state.final_confidence = min(state.llm_verdict.confidence, 0.5)
        state.final_reason = f"Guardrail violation: {'; '.join(violations)}"
    else:
        state.guardrail_passed = True
        state.final_severity = state.llm_verdict.severity
        state.final_confidence = state.llm_verdict.confidence
        state.final_reason = sanitize_reason(state.llm_verdict.reason)
        state.final_action = state.llm_verdict.action

    return state
