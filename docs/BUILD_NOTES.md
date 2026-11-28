# Build notes and learning path

## What is a SIEM?
A Security Information and Event Management system centralizes telemetry, correlates events and creates alerts for analyst review. Wazuh provides endpoint monitoring, log analysis and alerting. SentinelX is the analyst workflow layer in this portfolio.

## Event lifecycle in this project
1. An endpoint produces an event.
2. Wazuh agent collects telemetry.
3. Wazuh manager evaluates rules and emits an alert.
4. SentinelX receives normalized alert JSON.
5. Analyst reviews severity, endpoint, source IP, rule and MITRE mapping.
6. Analyst triages the alert or creates an incident.
7. Analyst records evidence and recommended remediation.

## Why use demo data?
Demo mode makes the dashboard usable before the physical/virtual lab is connected. The seeded sample IPs are reserved documentation ranges and are not indicators of actual malicious infrastructure.

## Suggested practical validation
- Open dashboard and confirm six demo alerts.
- Triage one alert to `investigating`.
- Create an incident.
- Add a documentation-only IOC.
- Export alerts to CSV.
- Post a test alert using the documented PowerShell command.
- Upload a Wazuh JSON-lines export from your own lab.

## Important distinction
A dashboard showing simulated alerts proves the application works. It does not prove endpoint detection. For a credible SOC portfolio, capture evidence of real Wazuh agent telemetry and explain the detection rule and investigation process.
