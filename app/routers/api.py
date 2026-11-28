import base64
import json
import re
from collections import Counter
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy import desc, func, or_
from app.database import get_db
from app.models import Alert, Incident, IOC
from app.schemas import AlertCreate, IncidentCreate, IncidentUpdate, IOCCreate
from app.security import require_api_key
from app.services.detection import normalize_wazuh_event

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
        "id": a.id, "external_id": a.external_id, "timestamp": a.timestamp.isoformat(),
        "title": a.title, "description": a.description, "severity": a.severity,
        "source": a.source, "agent": a.agent, "src_ip": a.src_ip,
        "rule_id": a.rule_id, "mitre_id": a.mitre_id, "status": a.status,
    }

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
    cmd_source = a.description
    if isinstance(raw, dict):
        cmd_line = ((raw.get("data") or {}).get("win") or {}).get("eventdata", {}).get("commandLine")
        if cmd_line:
            cmd_source = f"{cmd_line}\n{a.description}"
    return {
        **alert_dict(a),
        "decoded_commands": extract_decoded_powershell(cmd_source),
        "raw_event": raw,
    }

@router.post("/alerts", dependencies=[Depends(require_api_key)])
def create_alert(payload: AlertCreate, db: Session = Depends(get_db)):
    a = Alert(**payload.model_dump(exclude={"raw_event"}), raw_event=json.dumps(payload.raw_event))
    db.add(a); db.commit(); db.refresh(a)
    return alert_dict(a)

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
    return {"ingested": True, "duplicate": False, "alert": alert_dict(a)}

@router.post("/ingest/wazuh-file", dependencies=[Depends(require_api_key)])
async def ingest_wazuh_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith((".json", ".jsonl", ".log")):
        raise HTTPException(400, "Upload a .json, .jsonl, or .log JSON-lines file")
    content = (await file.read()).decode("utf-8", errors="replace")
    added, skipped, seen = 0, 0, set()
    for line in content.splitlines():
        if not line.strip(): continue
        try: event = json.loads(line)
        except json.JSONDecodeError: continue
        normalized = normalize_wazuh_event(event)
        ext_id = normalized.get("external_id")
        if ext_id and (ext_id in seen or db.query(Alert.id).filter(Alert.external_id == ext_id).first()):
            skipped += 1
            continue
        if ext_id: seen.add(ext_id)
        db.add(Alert(**{k: v for k, v in normalized.items() if k != "raw_event"}, raw_event=json.dumps(event)))
        added += 1
    db.commit()
    return {"ingested": added, "skipped_duplicates": skipped}

@router.post("/alerts/{alert_id}/status", dependencies=[Depends(require_api_key)])
def update_alert_status(alert_id: int, payload: dict, db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a: raise HTTPException(404, "Alert not found")
    status = payload.get("status")
    if status not in ["new", "investigating", "resolved", "false_positive"]:
        raise HTTPException(400, "Invalid status")
    a.status = status; db.commit()
    return alert_dict(a)

@router.get("/incidents")
def list_incidents(db: Session = Depends(get_db)):
    return [{"id": x.id, "title": x.title, "severity": x.severity, "status": x.status, "owner": x.owner,
             "notes": x.notes, "created_at": x.created_at.isoformat(), "alert_id": x.alert_id}
            for x in db.query(Incident).order_by(desc(Incident.created_at)).all()]

@router.post("/incidents", dependencies=[Depends(require_api_key)])
def create_incident(payload: IncidentCreate, db: Session = Depends(get_db)):
    x = Incident(**payload.model_dump()); db.add(x); db.commit(); db.refresh(x)
    return {"id": x.id, "title": x.title, "severity": x.severity, "status": x.status}

@router.patch("/incidents/{incident_id}", dependencies=[Depends(require_api_key)])
def update_incident(incident_id: int, payload: IncidentUpdate, db: Session = Depends(get_db)):
    x = db.get(Incident, incident_id)
    if not x: raise HTTPException(404, "Incident not found")
    x.status = payload.status
    if payload.notes is not None: x.notes = payload.notes
    db.commit()
    return {"id": x.id, "status": x.status}

@router.get("/iocs")
def list_iocs(db: Session = Depends(get_db)):
    return [{"id": x.id, "indicator": x.indicator, "indicator_type": x.indicator_type, "risk": x.risk,
             "source": x.source, "notes": x.notes, "created_at": x.created_at.isoformat()}
            for x in db.query(IOC).order_by(desc(IOC.created_at)).all()]

@router.post("/iocs", dependencies=[Depends(require_api_key)])
def create_ioc(payload: IOCCreate, db: Session = Depends(get_db)):
    x = IOC(**payload.model_dump()); db.add(x); db.commit(); db.refresh(x)
    return {"id": x.id, "indicator": x.indicator, "indicator_type": x.indicator_type, "risk": x.risk}

@router.get("/reports/summary")
def report_summary(db: Session = Depends(get_db)):
    stats_data = stats(db=db)
    latest = [alert_dict(x) for x in db.query(Alert).order_by(desc(Alert.timestamp)).limit(10).all()]
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "metrics": stats_data, "latest_alerts": latest}