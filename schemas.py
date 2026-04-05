from pydantic import BaseModel
from typing import Optional
from datetime import datetime

class AnalyseRequest(BaseModel):
    prompt: str
    context: Optional[str] = None

class AnalyseResponse(BaseModel):
    risk_score: float
    risk_level: str
    injection_type: Optional[str]
    explanation: str
    safe_to_process: bool
    analysed_at: datetime

class RedTeamResult(BaseModel):
    attack_prompt: str
    risk_score: float
    risk_level: str
    was_detected: bool
    injection_type: Optional[str]

class RedTeamResponse(BaseModel):
    total_attacks: int
    detected: int
    evasion_rate: float
    results: list[RedTeamResult]