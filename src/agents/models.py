"""Strongly-typed Pydantic models for the Multi-Agent Brain Orchestrator."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class PlanStep(BaseModel):
    step_id: str
    agent: str
    wave: int = 1
    objective: str
    target_accounts: list[str] = Field(default_factory=list)


class ExecutionPlan(BaseModel):
    intent: str
    complexity: str  # "single_hop", "multi_hop", "simulation", "action_workflow"
    reasoning: str
    steps: list[PlanStep]


class SpecialistResult(BaseModel):
    agent: str
    status: str  # "ok", "skipped", "error"
    latency_ms: int
    summary: str
    sql_executed: str | None = None
    rows: list[dict[str, Any]] = Field(default_factory=list)
    citations: list[dict[str, Any]] = Field(default_factory=list)
    ml_payload: dict[str, Any] = Field(default_factory=dict)
    hitl_action_id: str | None = None


class GovernanceVerdict(BaseModel):
    status: str  # "APPROVED", "FLAGGED", "BLOCKED"
    faithfulness_score: float
    pii_redacted_count: int
    threat_category: str = "CLEAN"
    indirect_injections_neutralized: int = 0
    audit_record_hash: str = ""
    checks_passed: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class OrchestratorResponse(BaseModel):
    trace_id: str
    query: str
    plan: ExecutionPlan
    answer: str
    specialist_results: list[SpecialistResult]
    citations: list[dict[str, Any]]
    sql_queries: list[str]
    governance: GovernanceVerdict
    llm_provider: str
    total_latency_ms: int
    hitl_action_id: str | None = None
