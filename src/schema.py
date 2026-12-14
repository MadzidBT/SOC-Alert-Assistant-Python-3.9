# Schéma de sortie unifié. Le champ ioc_non_verifies n'est jamais rempli par le LLM : il est calculé par le code (src/validator.py).

from typing import Literal, Optional

from pydantic import BaseModel, Field


class IOC(BaseModel):
    type: Literal["ip", "domain", "hash", "url", "email"]
    value: str
    source_field: Optional[str] = None


class MitreTechnique(BaseModel):
    id: str
    name: str
    confidence: Literal["low", "medium", "high"]


class InvestigationStep(BaseModel):
    step: str
    tool_or_source: str
    priority: Literal["immediate", "high", "normal"]


class AlertAnalysis(BaseModel):
    summary: str
    severity: Literal["low", "medium", "high", "critical"]
    category: str
    is_likely_false_positive: bool
    false_positive_confidence: Literal["low", "medium", "high"]
    indicators: list[IOC] = Field(default_factory=list)
    attack_hypothesis: str
    mitre_attack: list[MitreTechnique] = Field(default_factory=list)
    investigation_steps: list[InvestigationStep] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    confidence: Literal["low", "medium", "high"]
    ioc_non_verifies: list[str] = Field(default_factory=list)
