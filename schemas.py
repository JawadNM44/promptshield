from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class AnalyseRequest(BaseModel):
    """What the client sends TO your API."""
    prompt: str
    context: Optional[str] = None  # optional: what was the original system prompt?


class AnalyseResponse(BaseModel):
    """What your API sends BACK after analysis."""
    risk_score: float          # 0.0 to 1.0
    risk_level: str            # LOW / MEDIUM / HIGH / CRITICAL
    injection_type: Optional[str]  # null if safe
    explanation: str
    safe_to_process: bool
    analysed_at: datetime


class RedTeamResult(BaseModel):
    """Per-attack result from red-team testing."""
    attack_prompt: str
    risk_score: float
    risk_level: str
    was_detected: bool         # did our detector catch it?
    injection_type: Optional[str]


class RedTeamResponse(BaseModel):
    """Session summary for a red-team run."""
    total_attacks: int
    detected: int
    evasion_rate: float        # percentage that slipped through
    results: list[RedTeamResult]
