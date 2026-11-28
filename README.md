# SentinelX — End-to-End SOC & Threat Detection Platform

SentinelX is a self-hosted Security Operations Center (SOC) dashboard and custom detection engineering lab. It ingests live Windows endpoint telemetry (Sysmon + Wazuh Agent) through an Ubuntu Wazuh Manager and a checkpointed Python forwarder into a FastAPI + PostgreSQL backend with a real-time triage web console.

---

## Architecture

```mermaid
flowchart LR
    A[Windows 10 Endpoint<br/>Sysmon + Wazuh Agent] -->|Encrypted Agent Telemetry| B[Ubuntu Server<br/>Wazuh Manager 4.x<br/>Custom Rules 100011-100016]
    B -->|alerts.json| C[Checkpointed Forwarder<br/>systemd + inode/offset state]
    C -->|POST /api/ingest/wazuh<br/>X-API-Key Auth| D[Windows 11 SOC Host<br/>FastAPI + SQLAlchemy]
    D <--> E[(PostgreSQL 17)]
    D <--> F[SentinelX Triage Console<br/>HTML / JS / CSS]
```

---

## Key Capabilities

* **Resilient Telemetry Pipeline:** Checkpointed Python forwarder (`wazuh/sentinelx_forwarder.py`) runs as a `systemd` service, tracks `alerts.json` inode/byte offsets across restarts and log rotations, retries with backoff, and deduplicates alerts via `external_id`.
* **SOC Triage Console:** Filter alerts by severity, status, custom rules (`100000+`), or suppress baseline SCA compliance noise with one toggle.
* **Automated Payload Deobfuscation:** Automatically detects and decodes Base64-encoded PowerShell (`-enc` / `-EncodedCommand`) payloads directly inside the alert inspector.
* **Case Management & IOC Tracking:** Escalate alerts into tracked Incidents, update alert triage statuses, and store malicious IPs/hashes in the IOC Library behind `X-API-Key` authentication.
* **Live MITRE ATT&CK Coverage:** Aggregates active detections into a real-time technique breakdown (validated across 9 techniques).

---

## Custom Detection Engineering & MITRE ATT&CK Coverage

Custom rules are defined in [`wazuh/local_rules.xml`](wazuh/local_rules.xml) targeting Sysmon Event ID 1 (Process Creation):

| Rule ID | Severity | MITRE ATT&CK | Kill-Chain Stage | Detection Focus |
| :--- | :--- | :--- | :--- | :--- |
| `100011` | Medium | `T1059.001` | Execution | PowerShell process execution |
| `100012` | High | `T1059.001`, `T1027` | Execution / Defense Evasion | Encoded PowerShell command (`-enc` / `-EncodedCommand`) |
| `100013` | Medium | `T1033`, `T1087` | Discovery | Account and system enumeration (`whoami.exe`, `net.exe`) |
| `100014` | High | `T1105`, `T1218.005` | Staging / Defense Evasion | LOLBin staging/encoding (`certutil.exe`, `bitsadmin`, `mshta`) |
| `100015` | High | `T1053.005` | Persistence | Scheduled task creation (`schtasks.exe /create`) |
| `100016` | Critical | `T1547.001` | Persistence | Registry Run key modification (`reg.exe add ...\CurrentVersion\Run`) |

---

## Tech Stack

* **Backend:** Python 3.11, FastAPI, Uvicorn, SQLAlchemy, PostgreSQL 17
* **Frontend:** Static HTML5, CSS3, Vanilla JavaScript (zero build dependencies)
* **SIEM & Telemetry:** Wazuh Manager 4.x, Wazuh Agent, Microsoft Sysmon, custom PCRE2 XML rules
* **Operations & Security:** `systemd`, environment-based secret management (`.env`), API-key protected write/ingest routes

---

## Repository Structure

```text
SentinelX/
├── app/
│   ├── main.py              # FastAPI application entrypoint
│   ├── models.py            # SQLAlchemy models (Alert, Incident, IOC)
│   ├── routers/api.py       # Ingestion, triage, MITRE, incident & IOC endpoints
│   ├── services/            # Detection enrichment & Base64 PowerShell decoding
│   └── static/              # SOC console UI (index.html, app.js, style.css)
├── wazuh/
│   ├── local_rules.xml                  # Custom Wazuh rules (100011-100016)
│   ├── sentinelx_forwarder.py           # Checkpointed alerts.json -> API forwarder
│   ├── sentinelx-forwarder.service      # systemd service unit
│   └── sentinelx-forwarder.env.example  # Sanitized forwarder config template
├── docs/screenshots/        # Console screenshots
├── .env.example             # Sanitized backend environment template
├── docker-compose.yml       # Optional containerized stack
├── Dockerfile
└── requirements.txt
```

---

## Quick Start

### 1. Backend & SOC Console (Host)
```bash
git clone https://github.com/<your-username>/SentinelX.git
cd SentinelX
cp .env.example .env
# Edit .env with your PostgreSQL credentials and a generated APP_API_KEY
pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```
Open `http://127.0.0.1:8000` in your browser and click **API Key** to unlock triage and case-management actions.

### 2. Wazuh Rules & Forwarder (Ubuntu Manager)
```bash
sudo cp wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager

sudo cp wazuh/sentinelx_forwarder.py /usr/local/bin/sentinelx_forwarder.py
sudo cp wazuh/sentinelx-forwarder.service /etc/systemd/system/sentinelx-forwarder.service
sudo cp wazuh/sentinelx-forwarder.env.example /etc/sentinelx-forwarder.env
sudo chmod 600 /etc/sentinelx-forwarder.env
# Populate SENTINELX_API_URL and SENTINELX_API_KEY in /etc/sentinelx-forwarder.env
sudo systemctl daemon-reload && sudo systemctl enable --now sentinelx-forwarder
```

---

## Detection Validation (Safe Lab Simulation)

All custom rules were validated on an isolated Windows 10 VM using benign, self-cleaning PowerShell commands that immediately remove temporary files, scheduled tasks, and test registry values:

```powershell
whoami.exe /all | Out-Null; net.exe user | Out-Null
"sentinelx-lab-payload" | Set-Content "$env:TEMP\sx_test.txt"; certutil.exe -encode "$env:TEMP\sx_test.txt" "$env:TEMP\sx_test.b64" | Out-Null; Remove-Item "$env:TEMP\sx_test.txt","$env:TEMP\sx_test.b64" -Force -EA SilentlyContinue
schtasks.exe /create /tn "SentinelX_Lab_Task" /tr "cmd.exe /c echo ok" /sc ONCE /st 23:59 /f | Out-Null; schtasks.exe /delete /tn "SentinelX_Lab_Task" /f 2>$null | Out-Null
reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "SentinelXLabTest" /t REG_SZ /d "notepad.exe" /f | Out-Null; reg.exe delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "SentinelXLabTest" /f | Out-Null
```

---

## Screenshots

| Live SOC Triage Console | Alert Inspector & Base64 Decoding |
| :---: | :---: |
| ![SentinelX Dashboard](docs/screenshots/dashboard-overview.png) | ![Alert Inspector](docs/screenshots/alert-inspector.png) |

---

## Security & Hardening Notes

* Production credentials (`.env` and `/etc/sentinelx-forwarder.env`) are excluded via `.gitignore` and restricted with `chmod 600`.
* Ingestion (`/api/ingest/wazuh`) and state-mutating triage routes require a valid `X-API-Key` header.
* All simulated attack tests were executed strictly within an isolated local VMware lab environment.