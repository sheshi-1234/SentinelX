import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone

SEVERITY_WEIGHTS = {
    "critical": 22,
    "high": 12,
    "medium": 5,
    "low": 2,
    "info": 0,
}

PLAYBOOKS = {
    "100012": {
        "id": "PB-PS-ENC",
        "name": "Encoded PowerShell Execution Response",
        "tactic": "Execution / Defense Evasion",
        "mitre": ["T1059.001", "T1027"],
        "summary": "Investigate obfuscated PowerShell payloads to rule out stagers, C2 beacons, or fileless malware.",
        "containment": [
            "Isolate the affected Windows endpoint if the decoded command downloads external payloads or disables defenses.",
            "Terminate suspicious powershell.exe child processes and block outbound C2 IPs or domains at the firewall.",
            "Revoke active sessions or rotate credentials for the executing user account."
        ],
        "investigation": [
            "Review the decoded Base64 payload in SentinelX Alert Inspector for URLs, IPs, or secondary commands.",
            "Inspect Sysmon Event ID 1 parent process chain (ParentImage and ParentCommandLine) for Office, browser, or script-host spawning.",
            "Correlate Sysmon Event ID 3 (network connections) and Event ID 11 (file creation) within +/- 10 minutes."
        ],
        "remediation": [
            "Enable PowerShell Script Block Logging (Event ID 4104) and Constrained Language Mode where applicable.",
            "Remove dropped artifacts, persistence entries, and add observed IOCs to the SentinelX IOC Library."
        ]
    },
    "100016": {
        "id": "PB-REG-RUN",
        "name": "Registry Run Key Persistence Response",
        "tactic": "Persistence",
        "mitre": ["T1547.001"],
        "summary": "Contain unauthorized startup persistence written to Windows CurrentVersion Run registry keys.",
        "containment": [
            "Isolate the host from the network if the referenced binary resides in Temp, AppData, or Public folders.",
            "Record the exact registry value name and target binary path before deletion for forensic preservation."
        ],
        "investigation": [
            "Extract the SHA-256 hash of the executable referenced in the Run key and enrich it in the IOC Library.",
            "Identify the parent process and user account that executed reg.exe.",
            "Audit other autorun locations (RunOnce, Services, Startup folder, WMI subscriptions)."
        ],
        "remediation": [
            "Delete the unauthorized registry Run key entry and quarantine the referenced binary.",
            "Verify persistence does not respawn after reboot and reset impacted account credentials."
        ]
    },
    "100015": {
        "id": "PB-SCHTASK",
        "name": "Malicious Scheduled Task Persistence Response",
        "tactic": "Persistence / Privilege Escalation",
        "mitre": ["T1053.005"],
        "summary": "Validate newly registered Windows Scheduled Tasks for unauthorized execution or privilege escalation.",
        "containment": [
            "Disable the suspicious scheduled task immediately using schtasks /Change /TN <name> /DISABLE.",
            "Quarantine any script or binary referenced by the task action."
        ],
        "investigation": [
            "Inspect the task trigger, run-as principal (SYSTEM vs user), and full command arguments.",
            "Check Windows Security Event ID 4698 and TaskScheduler Operational logs for creation context."
        ],
        "remediation": [
            "Delete unauthorized tasks with schtasks /Delete /TN <name> /F.",
            "Restrict administrative privileges and monitor future task creation events."
        ]
    },
    "100014": {
        "id": "PB-LOLBIN",
        "name": "LOLBin Staging & Ingress Transfer Response",
        "tactic": "Command and Control / Defense Evasion",
        "mitre": ["T1105", "T1218.005"],
        "summary": "Respond to Living-off-the-Land binaries (certutil, bitsadmin, mshta) abused to stage or decode payloads.",
        "containment": [
            "Block any external URL or IP referenced in the command line at the perimeter firewall or proxy.",
            "Quarantine encoded, decoded, or downloaded files written to disk."
        ],
        "investigation": [
            "Inspect command arguments for -urlcache, -decode, -encode, or remote HTA/script references.",
            "Hash any newly created files and correlate subsequent process executions on the endpoint."
        ],
        "remediation": [
            "Apply WDAC or AppLocker policies restricting certutil, mshta, and bitsadmin for non-admin users.",
            "Document extracted indicators in the SentinelX IOC Library."
        ]
    },
    "100013": {
        "id": "PB-DISCOVERY",
        "name": "Account & System Enumeration Response",
        "tactic": "Discovery",
        "mitre": ["T1033", "T1087"],
        "summary": "Assess rapid local or domain reconnaissance commands (whoami, net user) for hands-on-keyboard intrusion.",
        "containment": [
            "Verify whether the activity matches authorized IT administration; isolate host if paired with execution or persistence alerts."
        ],
        "investigation": [
            "Check the parent process (cmd.exe, powershell.exe, web shell, or remote service) that spawned enumeration commands.",
            "Review all alerts on the same endpoint over the past 24 hours for kill-chain progression."
        ],
        "remediation": [
            "Enforce least-privilege group memberships and audit lateral movement paths from the source host."
        ]
    },
    "100011": {
        "id": "PB-PS-EXEC",
        "name": "Suspicious PowerShell Execution Response",
        "tactic": "Execution",
        "mitre": ["T1059.001"],
        "summary": "Triage PowerShell invocation against expected administrative baselines.",
        "containment": [
            "Terminate unauthorized PowerShell processes and block suspicious outbound destinations if observed."
        ],
        "investigation": [
            "Inspect full CommandLine, ParentImage, and CurrentDirectory fields in raw Sysmon telemetry.",
            "Confirm whether the executing user normally runs PowerShell scripts."
        ],
        "remediation": [
            "Enforce signed script execution policies and maintain baseline allowlists for routine admin tooling."
        ]
    },
    "default": {
        "id": "PB-GENERAL",
        "name": "Standard SOC Alert Triage Playbook",
        "tactic": "General Triage",
        "mitre": [],
        "summary": "Structured NIST 800-61 triage workflow for verifying, containing, and closing security detections.",
        "containment": [
            "Validate scope and determine whether endpoint isolation or account suspension is warranted.",
            "Block confirmed malicious IPs, domains, or hashes via perimeter and EDR controls."
        ],
        "investigation": [
            "Inspect raw telemetry fields (process tree, source IP, user account, and timestamp).",
            "Correlate related alerts on the same agent and enrich any external indicators in the IOC Library."
        ],
        "remediation": [
            "Document root cause, update alert status, and close or escalate the incident with lessons learned."
        ]
    }
}

MITRE_PLAYBOOK_MAP = {
    "T1027": "100012",
    "T1547": "100016",
    "T1053": "100015",
    "T1105": "100014",
    "T1218": "100014",
    "T1033": "100013",
    "T1087": "100013",
    "T1059": "100011",
}


def get_playbook_for_alert(rule_id: str = "", mitre_id: str = "", title: str = "") -> dict:
    rid = str(rule_id or "").strip()
    if rid in PLAYBOOKS:
        return PLAYBOOKS[rid]
    mitre_text = str(mitre_id or "").upper()
    for prefix, mapped_rule in MITRE_PLAYBOOK_MAP.items():
        if prefix in mitre_text:
            return PLAYBOOKS[mapped_rule]
    lower_title = str(title or "").lower()
    if "encoded" in lower_title and "powershell" in lower_title:
        return PLAYBOOKS["100012"]
    if "registry" in lower_title or "run key" in lower_title:
        return PLAYBOOKS["100016"]
    if "scheduled task" in lower_title or "schtasks" in lower_title:
        return PLAYBOOKS["100015"]
    if "certutil" in lower_title or "lolbin" in lower_title:
        return PLAYBOOKS["100014"]
    return PLAYBOOKS["default"]


def list_all_playbooks() -> list[dict]:
    return [v for k, v in PLAYBOOKS.items() if k != "default"] + [PLAYBOOKS["default"]]


def _http_get_json(url: str, headers: dict, timeout: int = 6) -> dict | None:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
        return None


def enrich_indicator(
    indicator: str,
    indicator_type: str,
    correlated_alerts: int,
    affected_agents: list[str],
    vt_key: str = "",
    abuse_key: str = "",
) -> dict:
    value = str(indicator or "").strip()
    itype = str(indicator_type or "ip").strip().lower()
    local_details = {
        "correlated_alerts": correlated_alerts,
        "affected_agents": affected_agents,
    }
    recommended_risk = "unknown"
    is_public_ip = False
    tags = []

    if itype == "ip":
        try:
            ip_obj = ipaddress.ip_address(value)
            local_details["ip_version"] = f"IPv{ip_obj.version}"
            if ip_obj.is_loopback:
                local_details["scope"] = "Loopback"
                tags.append("loopback")
                recommended_risk = "low"
            elif ip_obj.is_private:
                local_details["scope"] = "Private (RFC1918 / Internal)"
                tags.append("internal-network")
                recommended_risk = "medium" if correlated_alerts > 0 else "low"
            elif ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
                local_details["scope"] = "Reserved / Non-routable"
                tags.append("reserved")
                recommended_risk = "low"
            else:
                local_details["scope"] = "Public Routable"
                tags.append("external-ip")
                is_public_ip = True
                recommended_risk = "high" if correlated_alerts >= 3 else ("medium" if correlated_alerts > 0 else "unknown")
        except ValueError:
            local_details["scope"] = "Invalid IP format"
            tags.append("invalid-format")
    elif itype == "hash":
        clean_hex = re.fullmatch(r"[0-9a-fA-F]+", value) is not None
        hash_map = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
        algo = hash_map.get(len(value), "Unknown") if clean_hex else "Invalid hex"
        local_details["hash_algorithm"] = algo
        local_details["length"] = len(value)
        tags.append(algo.lower())
        recommended_risk = "high" if correlated_alerts > 0 else "unknown"
    elif itype in ("domain", "url"):
        parsed = urllib.parse.urlparse(value if "://" in value else f"http://{value}")
        host = parsed.hostname or value
        tld = host.rsplit(".", 1)[-1].lower() if "." in host else ""
        local_details["hostname"] = host
        local_details["tld"] = tld
        suspicious_tlds = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "ru", "pw", "cc", "zip"}
        if tld in suspicious_tlds:
            tags.append("suspicious-tld")
            recommended_risk = "high"
        elif correlated_alerts > 0:
            recommended_risk = "medium"
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""):
            tags.append("ip-literal-url")
            recommended_risk = "high"

    external = {}
    if vt_key:
        vt_headers = {"x-apikey": vt_key, "Accept": "application/json"}
        vt_url = None
        if itype == "ip" and is_public_ip:
            vt_url = f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(value)}"
        elif itype == "hash":
            vt_url = f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(value)}"
        elif itype == "domain":
            vt_url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(value)}"
        if vt_url:
            vt_data = _http_get_json(vt_url, vt_headers)
            stats = (((vt_data or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats")
            if isinstance(stats, dict):
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                external["virustotal"] = {
                    "malicious": mal,
                    "suspicious": susp,
                    "harmless": int(stats.get("harmless", 0)),
                    "undetected": int(stats.get("undetected", 0)),
                }
                if mal >= 3:
                    recommended_risk = "malicious"
                elif mal > 0 or susp >= 2:
                    recommended_risk = "high"
                elif recommended_risk == "unknown":
                    recommended_risk = "low"

    if abuse_key and itype == "ip" and is_public_ip:
        ab_url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(value)}&maxAgeInDays=90"
        ab_data = _http_get_json(ab_url, {"Key": abuse_key, "Accept": "application/json"})
        data = (ab_data or {}).get("data")
        if isinstance(data, dict):
            score = int(data.get("abuseConfidenceScore", 0))
            external["abuseipdb"] = {
                "abuse_confidence_score": score,
                "total_reports": int(data.get("totalReports", 0)),
                "country_code": data.get("countryCode") or "",
                "isp": data.get("isp") or "",
            }
            if score >= 75:
                recommended_risk = "malicious"
            elif score >= 35 and recommended_risk != "malicious":
                recommended_risk = "high"
            elif score >= 10 and recommended_risk in ("unknown", "low"):
                recommended_risk = "medium"

    if correlated_alerts > 0:
        tags.append(f"seen-in-{correlated_alerts}-alerts")

    parts = []
    if itype == "ip" and local_details.get("scope"):
        parts.append(f"Scope: {local_details['scope']}")
    if itype == "hash" and local_details.get("hash_algorithm"):
        parts.append(f"Algorithm: {local_details['hash_algorithm']}")
    if itype in ("domain", "url") and local_details.get("hostname"):
        parts.append(f"Host: {local_details['hostname']}")
    parts.append(f"Correlated alerts: {correlated_alerts}")
    if "virustotal" in external:
        vt = external["virustotal"]
        parts.append(f"VT: {vt['malicious']} malicious / {vt['suspicious']} suspicious")
    if "abuseipdb" in external:
        ab = external["abuseipdb"]
        parts.append(f"AbuseIPDB: {ab['abuse_confidence_score']}% ({ab['total_reports']} reports)")
    if not external:
        parts.append("Providers: Local SIEM correlation")

    return {
        "indicator": value,
        "indicator_type": itype,
        "recommended_risk": recommended_risk,
        "tags": tags,
        "local": local_details,
        "external": external,
        "external_providers_configured": {
            "virustotal": bool(vt_key),
            "abuseipdb": bool(abuse_key),
        },
        "summary": " | ".join(parts),
        "enriched_at": datetime.now(timezone.utc).isoformat(),
    }


def compute_analytics(alerts: list, open_incidents: int) -> dict:
    severity_counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    endpoint_map = defaultdict(lambda: {"agent": "", "total": 0, "open": 0, "critical": 0, "high": 0, "medium": 0, "raw_score": 0})
    rule_counts = Counter()

    open_weight = 0
    timestamps = []

    for a in alerts:
        sev = (a.severity or "info").lower()
        if sev not in severity_counts:
            sev = "info"
        severity_counts[sev] += 1
        if a.rule_id:
            rule_counts[a.rule_id] += 1

        is_open = a.status in ("new", "investigating")
        w = SEVERITY_WEIGHTS.get(sev, 0)
        if is_open:
            open_weight += w

        agent_name = a.agent or "unknown"
        ep = endpoint_map[agent_name]
        ep["agent"] = agent_name
        ep["total"] += 1
        if is_open:
            ep["open"] += 1
            ep["raw_score"] += w
        if sev == "critical":
            ep["critical"] += 1
        elif sev == "high":
            ep["high"] += 1
        elif sev == "medium":
            ep["medium"] += 1

        if a.timestamp:
            ts = a.timestamp
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            timestamps.append((ts, sev))

    env_score = min(100, open_weight + (open_incidents * 12))
    if env_score >= 75:
        risk_level = "Critical"
    elif env_score >= 45:
        risk_level = "High"
    elif env_score >= 20:
        risk_level = "Elevated"
    else:
        risk_level = "Low"

    endpoint_risks = []
    for ep in endpoint_map.values():
        score = min(100, ep["raw_score"])
        level = "Critical" if score >= 75 else ("High" if score >= 45 else ("Elevated" if score >= 20 else "Low"))
        endpoint_risks.append({
            "agent": ep["agent"],
            "risk_score": score,
            "risk_level": level,
            "total_alerts": ep["total"],
            "open_alerts": ep["open"],
            "critical": ep["critical"],
            "high": ep["high"],
            "medium": ep["medium"],
        })
    endpoint_risks.sort(key=lambda x: (x["risk_score"], x["open_alerts"], x["total_alerts"]), reverse=True)

    trend = []
    if timestamps:
        timestamps.sort(key=lambda x: x[0])
        span_hours = (timestamps[-1][0] - timestamps[0][0]).total_seconds() / 3600.0
        use_hourly = span_hours <= 36
        bucket_counts = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0})
        for ts, sev in timestamps:
            key = ts.strftime("%m-%d %H:00") if use_hourly else ts.strftime("%Y-%m-%d")
            bucket_counts[key]["total"] += 1
            if sev == "critical":
                bucket_counts[key]["critical"] += 1
            elif sev == "high":
                bucket_counts[key]["high"] += 1
        for label in sorted(bucket_counts.keys())[-12:]:
            entry = bucket_counts[label]
            trend.append({
                "bucket": label,
                "total": entry["total"],
                "critical": entry["critical"],
                "high": entry["high"],
            })

    return {
        "risk_score": env_score,
        "risk_level": risk_level,
        "severity_breakdown": severity_counts,
        "endpoint_risks": endpoint_risks[:8],
        "trend": trend,
        "top_rules": [{"rule_id": r, "count": c} for r, c in rule_counts.most_common(6)],
    }


def extract_vulnerabilities(alerts: list, limit: int = 50) -> dict:
    findings = {}
    cve_re = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

    for a in alerts:
        rid = str(a.rule_id or "")
        title_l = (a.title or "").lower()
        desc_l = (a.description or "").lower()
        is_sca = rid.startswith("19") or "sca" in title_l or "cis " in title_l
        is_cve = "cve-" in title_l or "cve-" in desc_l or "vulnerability" in title_l
        if not (is_sca or is_cve):
            continue

        raw = {}
        try:
            parsed = json.loads(a.raw_event or "{}")
            if isinstance(parsed, dict):
                raw = parsed
        except json.JSONDecodeError:
            raw = {}

        data = raw.get("data") or {}
        sca = data.get("sca") or {}
        vuln = data.get("vulnerability") or {}
        check = sca.get("check") or {}

        if check and str(check.get("result") or "").lower() == "passed":
            continue

        category = "CVE Vulnerability" if (vuln or is_cve) else "CIS / SCA Misconfiguration"
        cve_match = cve_re.search(f"{a.title} {a.description} {json.dumps(vuln)}")
        cve_id = vuln.get("cve") or (cve_match.group(0).upper() if cve_match else "")

        item_title = check.get("title") or vuln.get("title") or a.title
        remediation = check.get("remediation") or vuln.get("rationale") or ""
        rationale = check.get("rationale") or ""
        policy = sca.get("policy") or ""

        if not remediation:
            if sca.get("failed") is not None and sca.get("score") is not None:
                remediation = (
                    f"Policy '{policy or 'CIS Benchmark'}' compliance score is {sca.get('score')}% "
                    f"({sca.get('failed')} failed checks, {sca.get('passed', 0)} passed). "
                    f"Harden failed baseline controls on {a.agent}."
                )
            elif cve_id:
                remediation = f"Apply vendor security patch addressing {cve_id} on {a.agent}."
            else:
                remediation = f"Review and remediate configuration weakness reported by Wazuh rule {rid} on {a.agent}."

        sev = (vuln.get("severity") or a.severity or "medium").lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"

        failed_cnt = int(sca.get("failed") or 0)
        score_pct = sca.get("score")
        base_priority = {"critical": 95, "high": 80, "medium": 58, "low": 32, "info": 20}.get(sev, 50)
        if score_pct is not None:
            try:
                pct = float(score_pct)
                if pct < 40:
                    base_priority = max(base_priority, 82)
                    if sev in ("info", "low", "medium"):
                        sev = "high"
                elif pct < 70:
                    base_priority = max(base_priority, 64)
                    if sev in ("info", "low"):
                        sev = "medium"
            except (TypeError, ValueError):
                pass
        if cve_id:
            base_priority = min(100, base_priority + 8)

        dedup_key = (a.agent or "unknown", rid, item_title[:120])
        existing = findings.get(dedup_key)
        ts_iso = a.timestamp.isoformat() if a.timestamp else ""

        if existing:
            existing["occurrences"] += 1
            if ts_iso > existing["last_seen"]:
                existing["last_seen"] = ts_iso
                existing["alert_id"] = a.id
        else:
            findings[dedup_key] = {
                "alert_id": a.id,
                "agent": a.agent or "unknown",
                "rule_id": rid or "—",
                "category": category,
                "cve": cve_id,
                "title": item_title,
                "severity": sev,
                "priority_score": base_priority,
                "policy": policy,
                "compliance_score": score_pct,
                "failed_checks": failed_cnt if failed_cnt else None,
                "rationale": rationale,
                "remediation": remediation,
                "occurrences": 1,
                "last_seen": ts_iso,
            }

    items = sorted(
        findings.values(),
        key=lambda x: (x["priority_score"], x["occurrences"], x["last_seen"]),
        reverse=True,
    )
    summary = {
        "total_weaknesses": len(items),
        "critical_high": sum(1 for i in items if i["severity"] in ("critical", "high")),
        "medium": sum(1 for i in items if i["severity"] == "medium"),
        "low_info": sum(1 for i in items if i["severity"] in ("low", "info")),
    }
    return {"summary": summary, "items": items[:min(max(limit, 1), 200)]}


def build_incident_report_markdown(
    incident: dict,
    linked_alert: dict | None,
    decoded_commands: list[dict],
    playbook: dict,
    related_iocs: list[dict],
) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"# SentinelX Security Investigation Report — INC-{incident['id']}",
        "",
        f"**Generated:** {generated}  ",
        f"**Incident Title:** {incident['title']}  ",
        f"**Severity:** {str(incident['severity']).upper()}  ",
        f"**Status:** {incident['status']}  ",
        f"**Assigned Analyst:** {incident['owner']}  ",
        f"**Created At:** {incident['created_at']}",
        "",
        "## 1. Executive Summary",
        incident["notes"] or "No analyst notes recorded yet.",
        "",
    ]

    if linked_alert:
        lines.extend([
            "## 2. Triggering Detection & Telemetry",
            f"- **Alert ID:** #{linked_alert['id']}",
            f"- **Timestamp:** {linked_alert['timestamp']}",
            f"- **Endpoint:** {linked_alert['agent']}",
            f"- **Source IP:** {linked_alert['src_ip'] or 'N/A'}",
            f"- **Wazuh Rule ID:** {linked_alert['rule_id'] or 'N/A'}",
            f"- **MITRE ATT&CK:** {linked_alert['mitre_id'] or 'N/A'}",
            f"- **Detection Title:** {linked_alert['title']}",
            f"- **Details:** {linked_alert['description']}",
            "",
        ])
    else:
        lines.extend([
            "## 2. Triggering Detection & Telemetry",
            "Manually opened case (no single alert linked).",
            "",
        ])

    if decoded_commands:
        lines.append("## 3. Decoded Obfuscated Payloads")
        for idx, item in enumerate(decoded_commands, 1):
            lines.extend([
                f"### Payload {idx}",
                "```powershell",
                item["decoded"],
                "```",
                "",
            ])

    lines.extend([
        f"## {'4' if decoded_commands else '3'}. Indicators of Compromise (IOCs)",
    ])
    if related_iocs:
        lines.append("| Indicator | Type | Risk | Source | Context |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for ioc in related_iocs:
            lines.append(
                f"| `{ioc['indicator']}` | {ioc['indicator_type']} | {ioc['risk']} | {ioc['source']} | {ioc['notes']} |"
            )
    else:
        lines.append("No IOCs linked to this investigation yet.")
    lines.append("")

    sec_num = 5 if decoded_commands else 4
    lines.extend([
        f"## {sec_num}. Response Playbook ({playbook['id']} — {playbook['name']})",
        f"**Tactic:** {playbook['tactic']}",
        "",
        "### Containment",
        *[f"- [ ] {step}" for step in playbook["containment"]],
        "",
        "### Investigation",
        *[f"- [ ] {step}" for step in playbook["investigation"]],
        "",
        "### Remediation",
        *[f"- [ ] {step}" for step in playbook["remediation"]],
        "",
    ])
    return "\n".join(lines)


def build_executive_report_markdown(
    stats_data: dict,
    analytics: dict,
    mitre_rows: list[dict],
    incidents: list[dict],
    vuln_data: dict,
    iocs: list[dict],
) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# SentinelX Executive SOC Operations Report",
        "",
        f"**Generated:** {generated}  ",
        f"**Environment Risk Score:** {analytics['risk_score']}/100 ({analytics['risk_level']})",
        "",
        "## 1. Key Security Metrics",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Total Alerts (Active Scope) | {stats_data['total_alerts']} |",
        f"| Open Alerts Requiring Triage | {stats_data['open_alerts']} |",
        f"| Critical Severity Alerts | {stats_data['critical_alerts']} |",
        f"| Open Incidents | {stats_data['open_incidents']} |",
        f"| Tracked Weaknesses / SCA Findings | {vuln_data['summary']['total_weaknesses']} |",
        f"| Tracked Threat IOCs | {len(iocs)} |",
        "",
        "## 2. Endpoint Risk Posture",
        "| Endpoint | Risk Score | Level | Open Alerts | Critical | High |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for ep in analytics["endpoint_risks"]:
        lines.append(
            f"| `{ep['agent']}` | {ep['risk_score']}/100 | {ep['risk_level']} | {ep['open_alerts']} | {ep['critical']} | {ep['high']} |"
        )
    if not analytics["endpoint_risks"]:
        lines.append("| None | 0/100 | Low | 0 | 0 | 0 |")

    lines.extend([
        "",
        "## 3. Active MITRE ATT&CK Coverage",
        "| Technique | Detections |",
        "| :--- | :--- |",
    ])
    for m in mitre_rows:
        lines.append(f"| `{m['technique']}` | {m['count']} |")
    if not mitre_rows:
        lines.append("| None | 0 |")

    lines.extend([
        "",
        "## 4. Open & Recent Incidents",
    ])
    if incidents:
        lines.append("| ID | Title | Severity | Status | Owner |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for inc in incidents[:15]:
            lines.append(
                f"| INC-{inc['id']} | {inc['title']} | {inc['severity']} | {inc['status']} | {inc['owner']} |"
            )
    else:
        lines.append("No active incidents recorded.")

    lines.extend([
        "",
        "## 5. Top Prioritized Weaknesses & Misconfigurations",
    ])
    if vuln_data["items"]:
        lines.append("| Priority | Severity | Endpoint | Rule / CVE | Finding |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for v in vuln_data["items"][:10]:
            ref = v["cve"] or f"Rule {v['rule_id']}"
            lines.append(
                f"| {v['priority_score']}/100 | {v['severity']} | `{v['agent']}` | {ref} | {v['title']} |"
            )
    else:
        lines.append("No configuration weaknesses or CVEs recorded.")

    lines.append("")
    return "\n".join(lines)