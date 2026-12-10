import base64
import json
import re
from collections import Counter
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy import desc, func, or_
from app.config import settings
from app.database import get_db
from app.models import Alert, AttackChain, AttackChainAlert, Incident, IOC
from app.schemas import (
    AlertCreate,
    AttackChainDetailOut,
    AttackChainOut,
    AttackChainStatusUpdate,
    IncidentCreate,
    IncidentUpdate,
    IOCCreate,
)
from app.security import require_api_key
from app.services.correlation import correlate_alert
from app.services.detection import normalize_wazuh_event
from app.services.soc_intel import (
    build_executive_report_markdown,
    build_incident_report_markdown,
    compute_analytics,
    enrich_indicator,
    extract_vulnerabilities,
    get_playbook_for_alert,
    list_all_playbooks,
)

router = APIRouter(prefix="/api")

ENC_PS_RE = re.compile(
    r"(?i)(?:^|\s)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[\"']?([A-Za-z0-9+/=]{8,})[\"']?"
)


def extract_decoded_powershell(text: str) -> list[dict]:
    results = []
    seen = set()
    for match in ENC_PS_RE.finditer(text or ""):
        token = match.group(1).strip()
        if token in seen:
            continue
        seen.add(token)
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        decoded = None
        for encoding in ("utf-16le", "utf-8"):
            try:
                candidate = raw.decode(encoding).strip("\x00").strip()
                if candidate and sum(ch.isprintable() or ch in "\r\n\t" for ch in candidate) / len(candidate) >= 0.85:
                    decoded = candidate
                    break
            except Exception:
                continue
        if decoded:
            results.append({"encoded": token, "decoded": decoded})
    return results


@router.get("/health")
def health():
    return {"status": "ok", "service": "SentinelX API"}


@router.get("/stats")
def stats(hide_sca: bool = False, db: Session = Depends(get_db)):
    q = db.query(Alert)
    if hide_sca:
        q = q.filter(~Alert.rule_id.like("19%"))
    total = q.count()
    open_alerts = q.filter(Alert.status.in_(["new", "investigating"])).count()
    critical = q.filter(Alert.severity == "critical").count()
    incidents = db.query(Incident).filter(Incident.status != "closed").count()
    by_severity = {
        row[0]: row[1]
        for row in q.with_entities(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()
    }
    return {
        "total_alerts": total,
        "open_alerts": open_alerts,
        "critical_alerts": critical,
        "open_incidents": incidents,
        "by_severity": by_severity,
    }


@router.get("/analytics")
def analytics(hide_sca: bool = True, db: Session = Depends(get_db)):
    q = db.query(Alert)
    if hide_sca:
        q = q.filter(~Alert.rule_id.like("19%"))
    alerts = q.order_by(desc(Alert.timestamp)).limit(2000).all()
    open_incidents = db.query(Incident).filter(Incident.status != "closed").count()
    return compute_analytics(alerts, open_incidents)


@router.get("/vulnerabilities")
def list_vulnerabilities(limit: int = 50, db: Session = Depends(get_db)):
    alerts = (
        db.query(Alert)
        .filter(
            or_(
                Alert.rule_id.like("19%"),
                Alert.title.ilike("%sca%"),
                Alert.title.ilike("%cis %"),
                Alert.title.ilike("%cve-%"),
                Alert.title.ilike("%vulnerability%"),
                Alert.description.ilike("%cve-%"),
            )
        )
        .order_by(desc(Alert.timestamp))
        .limit(1500)
        .all()
    )
    return extract_vulnerabilities(alerts, limit=limit)


@router.get("/playbooks")
def get_playbooks():
    return list_all_playbooks()


@router.get("/mitre")
def mitre_coverage(hide_sca: bool = True, limit: int = 12, db: Session = Depends(get_db)):
    q = db.query(Alert.mitre_id).filter(Alert.mitre_id != "")
    if hide_sca:
        q = q.filter(~Alert.rule_id.like("19%"))
    counts = Counter()
    for (mitre_str,) in q.all():
        for tid in str(mitre_str).split(","):
            clean = tid.strip()
            if clean:
                counts[clean] += 1
    return [{"technique": k, "count": v} for k, v in counts.most_common(min(max(limit, 1), 50))]


def alert_dict(a: Alert):
    return {
        "id": a.id,
        "external_id": a.external_id,
        "timestamp": a.timestamp.isoformat(),
        "title": a.title,
        "description": a.description,
        "severity": a.severity,
        "source": a.source,
        "agent": a.agent,
        "src_ip": a.src_ip,
        "rule_id": a.rule_id,
        "mitre_id": a.mitre_id,
        "status": a.status,
    }


def _decode_alert_commands(a: Alert, raw):
    cmd_source = a.description
    if isinstance(raw, dict):
        cmd_line = ((raw.get("data") or {}).get("win") or {}).get("eventdata", {}).get("commandLine")
        if cmd_line:
            cmd_source = f"{cmd_line}\n{a.description}"
    return extract_decoded_powershell(cmd_source)


@router.get("/alerts")
def list_alerts(
    limit: int = 100,
    status: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    rule_id: str | None = None,
    mitre: str | None = None,
    hide_sca: bool = False,
    custom_only: bool = False,
    db: Session = Depends(get_db),
):
    q = db.query(Alert)
    if status:
        q = q.filter(Alert.status == status)
    if severity:
        q = q.filter(Alert.severity == severity)
    if rule_id:
        q = q.filter(Alert.rule_id == rule_id.strip())
    if mitre:
        q = q.filter(Alert.mitre_id.ilike(f"%{mitre.strip()}%"))
    if hide_sca:
        q = q.filter(~Alert.rule_id.like("19%"))
    if custom_only:
        q = q.filter(func.length(Alert.rule_id) >= 6, Alert.rule_id.like("1%"))
    if search and search.strip():
        pat = f"%{search.strip()}%"
        q = q.filter(
            or_(
                Alert.title.ilike(pat),
                Alert.description.ilike(pat),
                Alert.rule_id.ilike(pat),
                Alert.mitre_id.ilike(pat),
                Alert.agent.ilike(pat),
                Alert.src_ip.ilike(pat),
            )
        )
    rows = q.order_by(desc(Alert.timestamp)).limit(min(max(limit, 1), 500)).all()
    return [alert_dict(x) for x in rows]


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    try:
        raw = json.loads(a.raw_event)
    except json.JSONDecodeError:
        raw = a.raw_event
    return {
        **alert_dict(a),
        "decoded_commands": _decode_alert_commands(a, raw),
        "playbook": get_playbook_for_alert(a.rule_id, a.mitre_id, a.title),
        "raw_event": raw,
    }


@router.post("/alerts", dependencies=[Depends(require_api_key)])
def create_alert(payload: AlertCreate, db: Session = Depends(get_db)):
    a = Alert(**payload.model_dump(exclude={"raw_event"}), raw_event=json.dumps(payload.raw_event))
    db.add(a)
    db.commit()
    db.refresh(a)
    chain = correlate_alert(db, a)
    return {**alert_dict(a), "correlated_chain_id": chain.id if chain else None}


@router.post("/ingest/wazuh", dependencies=[Depends(require_api_key)])
def ingest_wazuh(payload: dict, db: Session = Depends(get_db)):
    normalized = normalize_wazuh_event(payload)
    ext_id = normalized.get("external_id")
    if ext_id:
        existing = db.query(Alert).filter(Alert.external_id == ext_id).first()
        if existing:
            return {"ingested": False, "duplicate": True, "alert": alert_dict(existing)}
    a = Alert(**{k: v for k, v in normalized.items() if k != "raw_event"}, raw_event=json.dumps(payload))
    db.add(a)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.query(Alert).filter(Alert.external_id == ext_id).first() if ext_id else None
        return {"ingested": False, "duplicate": True, "alert": alert_dict(existing) if existing else None}
    db.refresh(a)
    chain = correlate_alert(db, a)
    return {
        "ingested": True,
        "duplicate": False,
        "alert": alert_dict(a),
        "correlated_chain_id": chain.id if chain else None,
    }


@router.post("/ingest/wazuh-file", dependencies=[Depends(require_api_key)])
async def ingest_wazuh_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith((".json", ".jsonl", ".log")):
        raise HTTPException(400, "Upload a .json, .jsonl, or .log JSON-lines file")
    content = (await file.read()).decode("utf-8", errors="replace")
    added, skipped, seen = 0, 0, set()
    added_alerts: list[Alert] = []
    for line in content.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        normalized = normalize_wazuh_event(event)
        ext_id = normalized.get("external_id")
        if ext_id and (ext_id in seen or db.query(Alert.id).filter(Alert.external_id == ext_id).first()):
            skipped += 1
            continue
        if ext_id:
            seen.add(ext_id)
        new_alert = Alert(**{k: v for k, v in normalized.items() if k != "raw_event"}, raw_event=json.dumps(event))
        db.add(new_alert)
        added_alerts.append(new_alert)
        added += 1
    db.commit()
    chains_triggered: set[int] = set()
    for a in sorted(added_alerts, key=lambda x: x.timestamp or datetime.now(timezone.utc)):
        chain = correlate_alert(db, a)
        if chain:
            chains_triggered.add(chain.id)
    return {"ingested": added, "skipped_duplicates": skipped, "chains_triggered": len(chains_triggered)}

@router.post("/alerts/{alert_id}/status", dependencies=[Depends(require_api_key)])
def update_alert_status(alert_id: int, payload: dict, db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    status = payload.get("status")
    if status not in ["new", "investigating", "resolved", "false_positive"]:
        raise HTTPException(400, "Invalid status")
    a.status = status
    db.commit()
    return alert_dict(a)


def incident_dict(x: Incident):
    return {
        "id": x.id,
        "title": x.title,
        "severity": x.severity,
        "status": x.status,
        "owner": x.owner,
        "notes": x.notes,
        "created_at": x.created_at.isoformat(),
        "alert_id": x.alert_id,
    }


@router.get("/incidents")
def list_incidents(db: Session = Depends(get_db)):
    return [incident_dict(x) for x in db.query(Incident).order_by(desc(Incident.created_at)).all()]


@router.post("/incidents", dependencies=[Depends(require_api_key)])
def create_incident(payload: IncidentCreate, db: Session = Depends(get_db)):
    x = Incident(**payload.model_dump())
    db.add(x)
    db.commit()
    db.refresh(x)
    return {"id": x.id, "title": x.title, "severity": x.severity, "status": x.status}


@router.patch("/incidents/{incident_id}", dependencies=[Depends(require_api_key)])
def update_incident(incident_id: int, payload: IncidentUpdate, db: Session = Depends(get_db)):
    x = db.get(Incident, incident_id)
    if not x:
        raise HTTPException(404, "Incident not found")
    x.status = payload.status
    if payload.notes is not None:
        x.notes = payload.notes
    db.commit()
    return {"id": x.id, "status": x.status}


def ioc_dict(x: IOC):
    return {
        "id": x.id,
        "indicator": x.indicator,
        "indicator_type": x.indicator_type,
        "risk": x.risk,
        "source": x.source,
        "notes": x.notes,
        "created_at": x.created_at.isoformat(),
    }


@router.get("/iocs")
def list_iocs(db: Session = Depends(get_db)):
    return [ioc_dict(x) for x in db.query(IOC).order_by(desc(IOC.created_at)).all()]


@router.post("/iocs", dependencies=[Depends(require_api_key)])
def create_ioc(payload: IOCCreate, db: Session = Depends(get_db)):
    x = IOC(**payload.model_dump())
    db.add(x)
    db.commit()
    db.refresh(x)
    return {"id": x.id, "indicator": x.indicator, "indicator_type": x.indicator_type, "risk": x.risk}


@router.post("/iocs/{ioc_id}/enrich", dependencies=[Depends(require_api_key)])
def enrich_ioc(ioc_id: int, db: Session = Depends(get_db)):
    x = db.get(IOC, ioc_id)
    if not x:
        raise HTTPException(404, "IOC not found")
    pat = f"%{x.indicator.strip()}%"
    matches = (
        db.query(Alert.agent)
        .filter(
            or_(
                Alert.src_ip == x.indicator.strip(),
                Alert.description.ilike(pat),
                Alert.raw_event.ilike(pat),
            )
        )
        .limit(500)
        .all()
    )
    agents = sorted({m[0] for m in matches if m[0]})
    result = enrich_indicator(
        indicator=x.indicator,
        indicator_type=x.indicator_type,
        correlated_alerts=len(matches),
        affected_agents=agents,
        vt_key=settings.virustotal_api_key,
        abuse_key=settings.abuseipdb_api_key,
    )
    risk_rank = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "malicious": 4}
    if risk_rank.get(result["recommended_risk"], 0) > risk_rank.get(x.risk, 0):
        x.risk = result["recommended_risk"]
    base_notes = (x.notes or "").split(" || Enriched:")[0].strip()
    x.notes = f"{base_notes} || Enriched: {result['summary']}" if base_notes else f"Enriched: {result['summary']}"
    db.commit()
    db.refresh(x)
    return {"ioc": ioc_dict(x), "enrichment": result}


@router.get("/reports/incidents/{incident_id}")
def incident_report(incident_id: int, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    linked_alert = None
    decoded_commands = []
    playbook = get_playbook_for_alert(title=inc.title)
    related_iocs = []

    if inc.alert_id:
        a = db.get(Alert, inc.alert_id)
        if a:
            linked_alert = alert_dict(a)
            try:
                raw = json.loads(a.raw_event)
            except json.JSONDecodeError:
                raw = a.raw_event
            decoded_commands = _decode_alert_commands(a, raw)
            playbook = get_playbook_for_alert(a.rule_id, a.mitre_id, a.title)
            ioc_q = db.query(IOC).filter(
                or_(
                    IOC.indicator == a.src_ip if a.src_ip else False,
                    IOC.source.ilike(f"%Alert #{a.id}%"),
                )
            )
            related_iocs = [ioc_dict(i) for i in ioc_q.all()]

    inc_data = incident_dict(inc)
    markdown = build_incident_report_markdown(
        incident=inc_data,
        linked_alert=linked_alert,
        decoded_commands=decoded_commands,
        playbook=playbook,
        related_iocs=related_iocs,
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident": inc_data,
        "linked_alert": linked_alert,
        "decoded_commands": decoded_commands,
        "playbook": playbook,
        "related_iocs": related_iocs,
        "markdown": markdown,
    }


@router.get("/reports/executive")
def executive_report(hide_sca: bool = True, db: Session = Depends(get_db)):
    stats_data = stats(hide_sca=hide_sca, db=db)
    analytics_data = analytics(hide_sca=hide_sca, db=db)
    mitre_rows = mitre_coverage(hide_sca=hide_sca, limit=20, db=db)
    incidents_rows = list_incidents(db=db)
    vuln_data = list_vulnerabilities(limit=25, db=db)
    iocs_rows = list_iocs(db=db)
    markdown = build_executive_report_markdown(
        stats_data=stats_data,
        analytics=analytics_data,
        mitre_rows=mitre_rows,
        incidents=incidents_rows,
        vuln_data=vuln_data,
        iocs=iocs_rows,
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stats": stats_data,
        "analytics": analytics_data,
        "mitre": mitre_rows,
        "incidents": incidents_rows,
        "vulnerabilities": vuln_data,
        "iocs": iocs_rows,
        "markdown": markdown,
    }


@router.get("/reports/summary")
def report_summary(db: Session = Depends(get_db)):
    stats_data = stats(db=db)
    latest = [alert_dict(x) for x in db.query(Alert).order_by(desc(Alert.timestamp)).limit(10).all()]
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "metrics": stats_data, "latest_alerts": latest}


@router.get("/chains", response_model=list[AttackChainOut])
def list_attack_chains(status: str | None = None, db: Session = Depends(get_db)):
    q = db.query(AttackChain)
    if status:
        q = q.filter(AttackChain.status == status.upper())
    return (
        q.order_by((AttackChain.status != "OPEN").asc(), desc(AttackChain.last_seen))
        .limit(50)
        .all()
    )


@router.get("/chains/{chain_id}", response_model=AttackChainDetailOut)
def get_attack_chain(chain_id: int, db: Session = Depends(get_db)):
    chain = db.get(AttackChain, chain_id)
    if not chain:
        raise HTTPException(404, "Attack chain not found")
    linked_alerts = (
        db.query(Alert)
        .join(AttackChainAlert, AttackChainAlert.alert_id == Alert.id)
        .filter(AttackChainAlert.chain_id == chain_id)
        .order_by(Alert.timestamp.asc())
        .all()
    )
    return AttackChainDetailOut(
        **AttackChainOut.model_validate(chain).model_dump(),
        alerts=linked_alerts,
    )


@router.patch("/chains/{chain_id}", response_model=AttackChainOut, dependencies=[Depends(require_api_key)])
def update_attack_chain_status(
    chain_id: int,
    payload: AttackChainStatusUpdate,
    db: Session = Depends(get_db),
):
    chain = db.get(AttackChain, chain_id)
    if not chain:
        raise HTTPException(404, "Attack chain not found")
    chain.status = payload.status
    chain.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(chain)
    return chain