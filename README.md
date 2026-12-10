# SentinelX — End-to-End SOC & Threat Detection Platform

SentinelX is a self-hosted Security Operations Center (SOC) and detection engineering platform. It ingests live Windows endpoint telemetry (Sysmon + Wazuh Agent) through an Ubuntu Wazuh Manager and a checkpointed Python forwarder into a FastAPI + PostgreSQL 17 backend with an automated MITRE ATT&CK kill-chain correlation engine and an enterprise dark-mode web console.

---

## Architecture

```mermaid
flowchart LR
    A[Windows 10 Endpoint<br/>Sysmon + Wazuh Agent] -->|Encrypted Agent Telemetry| B[Ubuntu Server<br/>Wazuh Manager 4.x<br/>Custom Rules 100011-100016]
    B -->|alerts.json| C[Checkpointed Forwarder<br/>systemd + inode/offset state]
    C -->|POST /api/ingest/wazuh<br/>X-API-Key Auth| D[Windows 11 SOC Host<br/>FastAPI + SQLAlchemy<br/>+ Kill-Chain Correlation]
    D <--> E[(PostgreSQL 17)]
    D <--> F[SentinelX Console<br/>SIEM · SECOPS UI]
    D -.->|Optional IOC Lookup| G[VirusTotal / AbuseIPDB]
```

---

## Core SOC Capabilities

- **SIEM Integration:** Real-time ingestion of Windows Sysmon and Wazuh Manager telemetry via a `systemd`-managed Python forwarder (`wazuh/sentinelx_forwarder.py`) with inode/offset checkpointing, retry backoff, and `external_id` deduplication.
- **Custom Threat Detection:** Six custom PCRE2 Wazuh rules (`100011`–`100016`) covering execution, defense evasion, discovery, LOLBin staging, and persistence, alongside built-in Wazuh authentication and vulnerability detections.
- **MITRE ATT&CK Kill-Chain Correlation:** Automatically correlates multi-alert activity per endpoint within a 10-minute sliding window, mapping techniques (with parent/sub-technique fallback) to kill-chain tactics while filtering out CIS/SCA baseline noise (`19xxxx` rules).
- **Automated Attack Chain Classification & Triage:** Groups correlated multi-stage alerts into prioritized attack chains (`attack_chains` / `attack_chain_alerts`), computes chain risk scores (`80–98/100`), and supports chain inspection and status lifecycle updates directly from the **Active Attack Chains** panel (`/api/chains`).
- **Threat Hunting & Deobfuscation:** Full-text search across commands, rules, IPs, and endpoints; severity/status/custom-rule filters; independently scrollable slide-over raw JSON inspector with background scroll locking; and automatic UTF-16LE Base64 PowerShell (`-enc` / `-EncodedCommand`) decoding.
- **MITRE ATT&CK Mapping:** Live aggregation of active detections mapped to MITRE ATT&CK techniques (validated across 9 techniques) with interactive filter chips.
- **Risk Scoring & Telemetry Trends:** Live 0–100 environment and per-endpoint risk scoring, alert volume trend visualization, severity distribution analytics (`/api/analytics`), and a **Telemetry Snapshot** bar surfacing `High / Crit Share`, `Peak Bucket`, and `Top Risk Host`.
- **Vulnerability & Weakness Management:** Dedicated `/api/vulnerabilities` engine that deduplicates and prioritizes Wazuh CVE and CIS/SCA misconfiguration findings with remediation guidance.
- **Threat Intelligence & IOC Enrichment:** IOC Library supporting IPs, domains, URLs, and file hashes with one-click enrichment (`/api/iocs/{id}/enrich`) combining local SIEM alert correlation, RFC1918/hash classification, and optional VirusTotal / AbuseIPDB API lookups.
- **Incident Response & Playbooks:** Alert-to-incident escalation, lifecycle tracking (`open` → `investigating` → `contained` → `closed`), and rule/MITRE-mapped NIST 800-61 containment, investigation, and remediation checklists.
- **Investigation & Executive Reporting:** One-click Case Investigation Reports and Executive SOC Reports downloadable as Markdown (`.md`) or printable to PDF, plus filtered CSV alert exports.

---

## Kill-Chain Correlation Engine (Module 2)

Implemented in [`app/services/correlation.py`](app/services/correlation.py), the correlation engine evaluates real-time and historical Wazuh/Sysmon alerts per endpoint to surface multi-stage intrusions rather than isolated events.

### Correlation Logic
1. **Noise Filtering:** Excludes CIS/SCA baseline compliance alerts (`19xxxx` rule IDs and SCA/CIS titles) and alerts without MITRE ATT&CK technique tags.
2. **Sliding Window & Multi-Alert Threshold:** Evaluates alerts on the same endpoint within a **10-minute** rolling window (`CORRELATION_WINDOW_MINUTES = 10`), requiring **at least 2 distinct alerts** spanning **at least 2 distinct tactics** to prevent single-alert multi-tag false chains.
3. **Technique-to-Tactic Resolution:** Maps exact techniques and falls back to parent technique IDs (e.g., `T1087` / `T1087.001` → `Discovery`, `T1059` / `T1059.001` → `Execution`, `T1027` → `Defense Evasion`, `T1003` / `T1003.001` → `Credential Access`, `T1105` / `T1071` → `Command and Control`, `T1547.001` / `T1053.005` → `Persistence`).
4. **Active Chain Deduplication:** Appends subsequent in-window alerts to an existing `OPEN` chain on the same host and dynamically updates its `tactics`, `techniques`, `alert_count`, `risk_score`, and `last_seen` timestamp.

### Chain Classification Matrix

| Detected Tactic Combination | Chain Classification | Severity | Risk Score |
| :--- | :--- | :--- | :--- |
| 3+ distinct tactics | Multi-Stage Intrusion Kill Chain | `CRITICAL` | `98` |
| Execution + Persistence | Payload Execution & Persistence Chain | `CRITICAL` | `95` |
| Execution + Command and Control | Staged Payload Download & Execution | `CRITICAL` | `92` |
| Execution + Defense Evasion | Obfuscated Payload Execution Chain | `HIGH` | `88` |
| Discovery + Execution | Reconnaissance-to-Execution Chain | `HIGH` | `85` |
| Any other 2 tactics | Correlated Multi-Tactic Activity | `HIGH` | `80` |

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

- **Backend:** Python 3.11, FastAPI, Uvicorn, SQLAlchemy, PostgreSQL 17
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (zero build dependencies, print-ready PDF CSS)
- **SIEM & Telemetry:** Wazuh Manager 4.x, Wazuh Agent, Microsoft Sysmon, custom PCRE2 XML rules
- **Operations & Security:** `systemd`, `.env` secret management, `X-API-Key` protected ingestion and write routes, Docker

---

## Repository Structure

```text
SentinelX/
├── app/
│   ├── config.py            # Environment & optional TI provider settings
│   ├── main.py              # FastAPI entrypoint
│   ├── models.py            # SQLAlchemy models (Alert, Incident, IOC, AttackChain, AttackChainAlert)
│   ├── schemas.py           # Pydantic request/response schemas (alerts, chains, triage)
│   ├── routers/api.py       # Ingestion, triage, attack chains, analytics, vulns, IOC & report APIs
│   ├── services/
│   │   ├── correlation.py   # MITRE ATT&CK sliding-window kill-chain correlation engine
│   │   ├── detection.py     # Wazuh event normalization
│   │   └── soc_intel.py     # Risk scoring, CVE/SCA extractor, TI enrichment, playbooks & reports
│   └── static/              # Enterprise SOC UI (index.html, app.js, style.css)
├── wazuh/
│   ├── local_rules.xml                  # Custom Wazuh rules (100011-100016)
│   ├── sentinelx_forwarder.py           # Checkpointed alerts.json -> API forwarder
│   ├── sentinelx-forwarder.service      # systemd service unit
│   └── sentinelx-forwarder.env.example  # Sanitized forwarder config template
├── docs/screenshots/        # Console screenshots
├── .env.example             # Sanitized backend environment template
├── docker-compose.yml
├── Dockerfile
└── requirements.txt
```

---

## Quick Start

### 1. Backend & SOC Console (Host)
```bash
git clone [https://github.com/sheshi-1234/SentinelX.git](https://github.com/sheshi-1234/SentinelX.git)
cd SentinelX
cp .env.example .env
# Edit .env with your PostgreSQL credentials, APP_API_KEY, and optional VT/AbuseIPDB keys
pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```
Open `http://127.0.0.1:8000` and click **Unlock API Key** to enable triage, attack chain status updates, escalation, and IOC enrichment actions.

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

All custom rules and multi-stage kill-chain correlations were validated on an isolated Windows 10 VM using benign, self-cleaning commands executed within a 10-minute window:

```powershell
whoami.exe /all | Out-Null; net.exe user | Out-Null
"sentinelx-lab-payload" | Set-Content "$env:TEMP\sx_test.txt"; certutil.exe -encode "$env:TEMP\sx_test.txt" "$env:TEMP\sx_test.b64" | Out-Null; Remove-Item "$env:TEMP\sx_test.txt","$env:TEMP\sx_test.b64" -Force -EA SilentlyContinue
schtasks.exe /create /tn "SentinelX_Lab_Task" /tr "cmd.exe /c echo ok" /sc ONCE /st 23:59 /f | Out-Null; schtasks.exe /delete /tn "SentinelX_Lab_Task" /f 2>$null | Out-Null
reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "SentinelXLabTest" /t REG_SZ /d "notepad.exe" /f | Out-Null; reg.exe delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "SentinelXLabTest" /f | Out-Null
```

---

## Screenshots

| Live SOC Overview, Risk Score & Trends | Alert Inspector, Base64 Decoding & Playbook |
| :---: | :---: |
| ![SentinelX Dashboard](docs/screenshots/dashboard-overview.png) | ![Alert Inspector](docs/screenshots/alert-inspector.png) |

| Prioritized Vulnerabilities & Weaknesses | Executive & Case Investigation Reporting |
| :---: | :---: |
| ![Vulnerability Management](docs/screenshots/vulnerabilities.png) | ![SOC Report](docs/screenshots/soc-report.png) |

---

## Security & Hardening Notes

- Production credentials (`.env` and `/etc/sentinelx-forwarder.env`) are excluded via `.gitignore` and restricted with `chmod 600`.
- Ingestion (`/api/ingest/wazuh`) and all state-mutating triage, attack chain, incident, and enrichment routes require a valid `X-API-Key` header.
- All simulated attack tests were executed strictly within an isolated local VMware lab environment.

## License
This project is licensed under the [MIT License](LICENSE).