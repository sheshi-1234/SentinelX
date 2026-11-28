from pydantic import BaseModel, Field
from typing import Literal, Any

Severity = Literal["critical", "high", "medium", "low", "info"]

class AlertCreate(BaseModel):
    title: str = Field(min_length=2, max_length=240)
    description: str = ""
    severity: Severity = "medium"
    source: str = "manual"
    agent: str = "unknown"
    src_ip: str = ""
    rule_id: str = ""
    mitre_id: str = ""
    raw_event: dict[str, Any] = {}

class IncidentCreate(BaseModel):
    title: str
    severity: Severity = "medium"
    owner: str = "SOC Analyst"
    notes: str = ""
    alert_id: int | None = None

class IncidentUpdate(BaseModel):
    status: Literal["open", "investigating", "contained", "closed"]
    notes: str | None = None

class IOCCreate(BaseModel):
    indicator: str = Field(min_length=3, max_length=255)
    indicator_type: Literal["ip", "domain", "hash", "url"]
    risk: Literal["unknown", "low", "medium", "high", "malicious"] = "unknown"
    source: str = "manual"
    notes: str = ""
