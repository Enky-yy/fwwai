"""LangGraph agent graph for AI Firewall threat classification."""

from typing import Literal
from langgraph.graph import StateGraph, END
from langchain_core.runnables import RunnableConfig
from .state import AgentState, ThreatFeatures, FirewallVerdict
from .llm import NVIDIA_LLM
from .guardrails import apply_guardrails
import json


class FirewallAgentGraph:
    """LangGraph-based agent for threat classification with guardrails."""

    def __init__(self, llm: NVIDIA_LLM):
        self.llm = llm
        self.graph = self._build_graph()

    def _build_graph(self) -> StateGraph:
        builder = StateGraph(AgentState)

        # Nodes
        builder.add_node("validate_input", self.validate_input_node)
        builder.add_node("llm_classify", self.llm_classify_node)
        builder.add_node("apply_guardrails", self.apply_guardrails_node)
        builder.add_node("final_decision", self.final_decision_node)

        # Edges
        builder.add_edge("validate_input", "llm_classify")
        builder.add_edge("llm_classify", "apply_guardrails")
        builder.add_edge("apply_guardrails", "final_decision")
        builder.add_edge("final_decision", END)

        # Entry point
        builder.set_entry_point("validate_input")

        return builder.compile()

    async def validate_input_node(self, state: AgentState) -> AgentState:
        """Validate incoming features before sending to LLM."""
        features = state.features
        # Basic sanity checks
        if not features.src_ip or not features.dst_ip:
            state.final_action = "alert"
            state.final_severity = "low"
            state.final_reason = "Invalid packet features"
            return state
        return state

    async def llm_classify_node(self, state: AgentState) -> AgentState:
        """Send features to NVIDIA Nemotron LLM for classification."""
        try:
            features_json = state.features.model_dump_json()
            verdict = await self.llm.classify_threat(features_json)
            state.llm_verdict = verdict
        except Exception as e:
            state.retry_count += 1
            if state.retry_count >= state.max_retries:
                state.final_action = "alert"
                state.final_severity = "medium"
                state.final_reason = f"LLM unavailable after {state.max_retries} retries: {e}"
            # Guardrails will handle the missing verdict
        return state

    async def apply_guardrails_node(self, state: AgentState) -> AgentState:
        """Apply prompt injection and safety guardrails."""
        features_dict = state.features.model_dump()
        return apply_guardrails(state, features_dict)

    async def final_decision_node(self, state: AgentState) -> AgentState:
        """Finalize the decision based on guardrailed state."""
        # If guardrails failed, final_action is already set to alert
        # If guardrails passed, use LLM verdict
        return state

    async def classify(self, features: ThreatFeatures) -> AgentState:
        """Run the full graph and return the final state."""
        initial_state = AgentState(features=features)
        final_state = await self.graph.ainvoke(initial_state)
        return AgentState.model_validate(final_state)
