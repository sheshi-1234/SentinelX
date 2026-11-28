from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from app.models import Alert, Incident, IOC

SAMPLES = [
    ("Repeated failed logons detected", "Multiple authentication failures for a single account. Validate source and check for subsequent success.", "high", "WIN-CLIENT-01", "192.0.2.45", "60122", "T1110"),
    ("Suspicious PowerShell command line", "Encoded PowerShell execution observed in a lab event. Inspect parent process and command line.", "high", "WIN-CLIENT-01", "192.0.2.20", "91801", "T1059.001"),
    ("New local user account created", "A new local account was created. Confirm change authorization and account owner.", "medium", "WIN-CLIENT-01", "", "60123", "T1136.001"),
    ("SSH authentication failures", "Several failed SSH authentication attempts. Review source address and authentication policy.", "medium", "DEBIAN-ENDPOINT", "198.51.100.23", "5710", "T1110"),
    ("File integrity change detected", "A monitored configuration file changed. Validate change ticket and file hash.", "low", "DEBIAN-ENDPOINT", "", "550", "T1565.001"),
    ("Unusual outbound connection", "An endpoint initiated a connection to an uncommon destination. Validate process and business purpose.", "critical", "DEBIAN-ENDPOINT", "203.0.113.77", "100201", "T1071"),
]
def seed_demo(db: Session):
    if db.query(Alert).count() > 0: return
    now = datetime.now(timezone.utc)
    for i, row in enumerate(SAMPLES):
        title, desc, sev, agent, ip, rule, mitre = row
        db.add(Alert(timestamp=now-timedelta(minutes=i*17), title=title, description=desc, severity=sev,
                     source="SentinelX simulated telemetry", agent=agent, src_ip=ip, rule_id=rule,
                     mitre_id=mitre, status="new", raw_event='{"demo": true}'))
    db.add(Incident(title="Investigate repeated authentication failures", severity="high", status="investigating",
                    owner="SOC Analyst", notes="Demo incident. Confirm whether any successful logon followed the failures.", alert_id=1))
    db.add(IOC(indicator="203.0.113.77", indicator_type="ip", risk="unknown", source="demo",
               notes="Documentation-only TEST-NET address; not a real malicious IOC."))
    db.commit()
