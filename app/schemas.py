from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field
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

ChainStatus = Literal["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"]


class LinkedAlertSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    title: str
    severity: str
    agent: str | None = None
    rule_id: str | None = None
    mitre_id: str | None = None
    status: str


class AttackChainOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    chain_name: str
    agent: str
    severity: str
    status: str
    tactics: list[str]
    techniques: list[str]
    alert_count: int
    risk_score: int
    first_seen: datetime
    last_seen: datetime


class AttackChainDetailOut(AttackChainOut):
    alerts: list[LinkedAlertSummary] = []


class AttackChainStatusUpdate(BaseModel):
    status: ChainStatus