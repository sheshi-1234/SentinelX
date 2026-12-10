from datetime import datetime, timedelta, timezone
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models import Alert, AttackChain, AttackChainAlert

TECHNIQUE_TO_TACTIC: dict[str, str] = {
    "T1087": "Discovery",
    "T1087.001": "Discovery",
    "T1059": "Execution",
    "T1059.001": "Execution",
    "T1059.003": "Execution",
    "T1027": "Defense Evasion",
    "T1105": "Command and Control",
    "T1547": "Persistence",
    "T1547.001": "Persistence",
    "T1003": "Credential Access",
    "T1003.001": "Credential Access",
    "T1053": "Persistence",
    "T1053.005": "Persistence",
    "T1071": "Command and Control",
}

TACTIC_ORDER: dict[str, int] = {
    "Discovery": 1,
    "Execution": 2,
    "Defense Evasion": 3,
    "Credential Access": 4,
    "Command and Control": 5,
    "Persistence": 6,
}

CORRELATION_WINDOW_MINUTES = 10


def _as_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def classify_chain(tactics: list[str]) -> tuple[str, str, int]:
    tactic_set = set(tactics)

    if len(tactic_set) >= 3:
        return ("Multi-Stage Intrusion Kill Chain", "CRITICAL", 98)
    if "Execution" in tactic_set and "Persistence" in tactic_set:
        return ("Payload Execution & Persistence Chain", "CRITICAL", 95)
    if "Execution" in tactic_set and "Command and Control" in tactic_set:
        return ("Staged Payload Download & Execution", "CRITICAL", 92)
    if "Discovery" in tactic_set and "Execution" in tactic_set:
        return ("Reconnaissance-to-Execution Chain", "HIGH", 85)
    if "Execution" in tactic_set and "Defense Evasion" in tactic_set:
        return ("Obfuscated Payload Execution Chain", "HIGH", 88)

    return ("Correlated Multi-Tactic Activity", "HIGH", 80)


def extract_tactics_and_techniques(alerts: list[Alert]) -> tuple[list[str], list[str]]:
    tactics_found: set[str] = set()
    techniques_found: set[str] = set()

    for alert in alerts:
        raw_mitre = (alert.mitre_id or "").strip().upper()
        if not raw_mitre:
            continue
        for tid in [t.strip() for t in raw_mitre.split(",") if t.strip()]:
            techniques_found.add(tid)
            base_tid = tid.split(".")[0]
            if tid in TECHNIQUE_TO_TACTIC:
                tactics_found.add(TECHNIQUE_TO_TACTIC[tid])
            elif base_tid in TECHNIQUE_TO_TACTIC:
                tactics_found.add(TECHNIQUE_TO_TACTIC[base_tid])

    ordered_tactics = sorted(tactics_found, key=lambda t: TACTIC_ORDER.get(t, 99))
    return ordered_tactics, sorted(techniques_found)


def correlate_alert(db: Session, new_alert: Alert) -> AttackChain | None:
    if not new_alert.agent or not new_alert.mitre_id:
        return None

    if (new_alert.rule_id or "").startswith("19"):
        return None

    source_lower = (new_alert.source or "").lower()
    title_lower = (new_alert.title or "").lower()
    if "sca" in source_lower or "cis" in title_lower:
        return None

    anchor_time = _as_utc(new_alert.timestamp)
    window_start = anchor_time - timedelta(minutes=CORRELATION_WINDOW_MINUTES)

    recent_alerts = (
        db.query(Alert)
        .filter(
            Alert.agent == new_alert.agent,
            Alert.mitre_id.isnot(None),
            Alert.mitre_id != "",
            or_(Alert.rule_id.is_(None), ~Alert.rule_id.like("19%")),
            Alert.timestamp >= window_start,
            Alert.timestamp <= anchor_time,
        )
        .order_by(Alert.timestamp.asc())
        .all()
    )
    if len(recent_alerts) < 2:
        return None

    tactics, techniques = extract_tactics_and_techniques(recent_alerts)
    if len(tactics) < 2:
        return None

    chain_name, severity, risk_score = classify_chain(tactics)
    timestamps = [_as_utc(a.timestamp) for a in recent_alerts]
    first_seen = min(timestamps)
    last_seen = max(timestamps)
    now_utc = datetime.now(timezone.utc)

    existing_chain = (
        db.query(AttackChain)
        .filter(
            AttackChain.agent == new_alert.agent,
            AttackChain.status == "OPEN",
            AttackChain.last_seen >= window_start,
            AttackChain.first_seen <= anchor_time,
        )
        .order_by(AttackChain.last_seen.desc())
        .first()
    )

    if existing_chain:
        existing_chain.chain_name = chain_name
        existing_chain.severity = severity
        existing_chain.risk_score = max(existing_chain.risk_score, risk_score)
        existing_chain.tactics = tactics
        existing_chain.techniques = techniques
        existing_chain.first_seen = min(_as_utc(existing_chain.first_seen), first_seen)
        existing_chain.last_seen = max(_as_utc(existing_chain.last_seen), last_seen)
        existing_chain.updated_at = now_utc
        chain = existing_chain
    else:
        chain = AttackChain(
            chain_name=chain_name,
            agent=new_alert.agent,
            severity=severity,
            status="OPEN",
            tactics=tactics,
            techniques=techniques,
            alert_count=len(recent_alerts),
            risk_score=risk_score,
            first_seen=first_seen,
            last_seen=last_seen,
            created_at=now_utc,
            updated_at=now_utc,
        )
        db.add(chain)
        db.flush()

    existing_links = {
        row.alert_id
        for row in db.query(AttackChainAlert.alert_id)
        .filter(AttackChainAlert.chain_id == chain.id)
        .all()
    }

    for alert in recent_alerts:
        if alert.id not in existing_links:
            db.add(AttackChainAlert(chain_id=chain.id, alert_id=alert.id))
            existing_links.add(alert.id)

    chain.alert_count = len(existing_links)
    db.commit()
    db.refresh(chain)
    return chain