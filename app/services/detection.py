from datetime import datetime, timezone

def severity_from_wazuh(level: int) -> str:
    if level >= 12: return "critical"
    if level >= 10: return "high"
    if level >= 7: return "medium"
    if level >= 4: return "low"
    return "info"

def parse_wazuh_timestamp(ts: str | None) -> datetime:
    if not ts:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)

def normalize_wazuh_event(event: dict) -> dict:
    rule = event.get("rule") or {}
    agent = event.get("agent") or {}
    data = event.get("data") or {}
    eventdata = (data.get("win") or {}).get("eventdata") or {}

    mitre = rule.get("mitre") or {}
    mitre_ids = mitre.get("id") or []
    mitre_id = ", ".join(str(x) for x in mitre_ids) if isinstance(mitre_ids, list) else str(mitre_ids)

    rule_id = str(rule.get("id", ""))
    level = int(rule.get("level", 0) or 0)

    details = [f"Rule {rule_id or 'unknown'} (lvl {level})"]
    if eventdata.get("user"):
        details.append(f"User: {eventdata['user']}")
    if eventdata.get("image"):
        details.append(f"Image: {eventdata['image']}")
    if eventdata.get("commandLine"):
        cmd = str(eventdata["commandLine"]).strip()
        details.append(f"Cmd: {cmd[:217] + '...' if len(cmd) > 220 else cmd}")

    ext_id = str(event.get("id") or "").strip() or None
    src_ip = str(data.get("srcip") or data.get("src_ip") or agent.get("ip") or "")

    return {
        "external_id": ext_id[:120] if ext_id else None,
        "timestamp": parse_wazuh_timestamp(event.get("timestamp")),
        "title": str(rule.get("description") or "Wazuh security alert")[:240],
        "description": " | ".join(details),
        "severity": severity_from_wazuh(level),
        "source": "Wazuh",
        "agent": str(agent.get("name") or agent.get("id") or "unknown")[:120],
        "src_ip": src_ip[:64],
        "rule_id": rule_id[:40],
        "mitre_id": mitre_id[:120],
        "raw_event": event,
    }