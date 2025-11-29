# SOAR-lite Incident Playbook Engine

A lightweight, educational Security Orchestration, Automation, and Response (SOAR) engine for learning incident response automation concepts. This project demonstrates how SOC teams use playbooks to automate repetitive tasks during security incident investigations.

## Why This Project Exists

Real-world SOAR platforms (Splunk SOAR, Palo Alto XSOAR, IBM Resilient) are complex enterprise tools. This project strips away that complexity to teach the core concepts:

- **Playbooks-as-code**: Define incident response procedures in version-controlled YAML
- **Event-driven automation**: Automatically trigger actions based on security alerts
- **Case management**: Track investigation progress with structured logging

Perfect for aspiring SOC analysts, security engineers, or anyone wanting to understand how modern security teams automate incident response.

---

## Concepts

### Events

Events are security alerts from a SIEM (Security Information and Event Management) system. In production, these would come from tools like Splunk, Elastic SIEM, or Microsoft Sentinel. Here, we simulate them with JSON files.

Each event contains:
- `id` - Unique identifier
- `source` - Origin system (sshd, waf, auditd, etc.)
- `event_type` - Category of alert (ssh_auth_failure, web_sqli, process_priv_esc)
- `severity` - Risk level (low, medium, high, critical)
- `timestamp` - When the event occurred
- `host`, `user`, `ip` - Context about the affected system
- `message` - Human-readable description
- `tags` - Labels for classification and playbook matching

### Playbooks

Playbooks are YAML files that define automated response procedures. Each playbook contains:

```yaml
id: pb_auth_bruteforce
name: SSH Brute Force Detection Response
description: Respond to brute-force login attempts

mitre_attack:
  technique_id: T1110
  technique_name: Brute Force

trigger:
  any_tags: [POSSIBLE_BRUTEFORCE, SUSPICIOUS_SUCCESS]
  min_severity: medium

steps:
  - action: add_comment
    params:
      comment: "Investigating brute-force from {ip}"
  - action: tag_event
    params:
      tag: SSH_BRUTEFORCE
  - action: set_status
    params:
      status: ESCALATE_TIER2
```

### Triggers

Triggers determine which playbooks run for a given event. The engine supports:

| Trigger | Description |
|---------|-------------|
| `any_tags` | Event must have **at least one** of these tags |
| `all_tags` | Event must have **all** of these tags |
| `min_severity` | Event severity must meet or exceed this level |
| `event_types` | Event type must be in this list |

Severity levels (lowest to highest): `low` → `medium` → `high` → `critical`

### Actions

Actions are the automated steps executed by playbooks:

| Action | Description |
|--------|-------------|
| `add_comment` | Add an investigation note to the case log |
| `run_command` | Execute a shell command (for triage scripts, enrichment, etc.) |
| `tag_event` | Add a classification tag to the event |
| `set_status` | Update case status (OPEN, ESCALATE_TIER2, CLOSED, etc.) |
| `log_message` | Write a structured log entry |

Parameters support template variables like `{ip}`, `{host}`, `{user}`, `{message}` that are replaced with event data.

### Cases

When a playbook runs, it creates a **case folder** containing:

```
cases/
└── case-evt-001-pb_auth_bruteforce-20251129101532/
    ├── event.json        # Original event data
    ├── case_meta.json    # Playbook info, timestamps, step results
    ├── case.log          # Human-readable execution log
    └── command_1.log     # Output from run_command actions (if any)
```

---

## Installation

### Requirements

- Python 3.8+
- PyYAML

### Setup

```bash
# Clone the repository
git clone https://github.com/Neder-h/soar-lite-incident-playbooks.git
cd soar-lite-incident-playbooks

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

### Run the Engine

```bash
python -m engine.soar_engine \
    --events events/sample_events.json \
    --playbooks-dir playbooks \
    --cases-dir cases
```

### Command-Line Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `--events` | Path to JSON or JSONL file with events | *required* |
| `--playbooks-dir` | Directory containing YAML playbooks | *required* |
| `--cases-dir` | Output directory for case folders | `./cases` |

### Example Output

```
INFO - Loaded 10 events from events/sample_events.json
INFO - Loaded 3 playbooks from playbooks/
INFO - Event evt-001: matched 1 playbook(s)
INFO - Running playbook 'pb_auth_bruteforce' for event 'evt-001'
INFO - [evt-001] Step 1/4: add_comment - SUCCESS
INFO - [evt-001] Step 2/4: tag_event - SUCCESS
INFO - [evt-001] Step 3/4: run_command - SUCCESS
INFO - [evt-001] Step 4/4: set_status - SUCCESS
INFO - Completed: 10 events processed, 6 playbook runs triggered
```

### Inspect a Case

```bash
# View case metadata
cat cases/case-evt-001-pb_auth_bruteforce-*/case_meta.json | python -m json.tool

# Read the investigation log
cat cases/case-evt-001-pb_auth_bruteforce-*/case.log
```

---

## Case Folder Structure

Each case folder contains a complete record of the automated investigation:

### `event.json`
The original event that triggered the playbook:
```json
{
  "id": "evt-001",
  "event_type": "ssh_auth_failure",
  "severity": "medium",
  "host": "prod-web-01",
  "ip": "192.168.1.105",
  "tags": ["POSSIBLE_BRUTEFORCE", "SSH"]
}
```

### `case_meta.json`
Execution metadata and step-by-step results:
```json
{
  "case_id": "case-evt-001-pb_auth_bruteforce-20251129101532",
  "event_id": "evt-001",
  "playbook_id": "pb_auth_bruteforce",
  "playbook_name": "SSH Brute Force Detection Response",
  "created_at": "2025-11-29T10:15:32.123456+00:00",
  "status": "completed",
  "steps": [
    {"step": 1, "action": "add_comment", "status": "SUCCESS"},
    {"step": 2, "action": "tag_event", "status": "SUCCESS"},
    {"step": 3, "action": "run_command", "status": "SUCCESS"},
    {"step": 4, "action": "set_status", "status": "SUCCESS"}
  ]
}
```

### `case.log`
Human-readable execution trace:
```
[2025-11-29T10:15:32] Case created for event evt-001
[2025-11-29T10:15:32] Running playbook: SSH Brute Force Detection Response
[2025-11-29T10:15:32] Step 1/4: add_comment - SUCCESS
[2025-11-29T10:15:32] Step 2/4: tag_event - SUCCESS
[2025-11-29T10:15:32] Step 3/4: run_command - SUCCESS
[2025-11-29T10:15:32] Step 4/4: set_status - SUCCESS
[2025-11-29T10:15:32] Playbook execution completed
```

### `command_*.log`
Output captured from `run_command` actions:
```
Triage: checking failed SSH attempts for IP 192.168.1.105 on host prod-web-01
```

---

## How This Relates to Real SOAR / SOC Work

This project demonstrates skills directly applicable to Security Operations Center (SOC) roles:

### Playbooks-as-Code
Modern SOC teams version-control their playbooks in Git, enabling peer review, change tracking, and rollback—just like application code.

### Automation Thinking
The ability to decompose manual investigation steps into automated actions is a core SOAR engineering skill.

### Incident Response Workflows
Understanding trigger conditions, enrichment steps, and escalation paths mirrors real-world IR runbooks.

### MITRE ATT&CK Mapping
Tagging playbooks with ATT&CK technique IDs (T1110, T1548, T1190) demonstrates threat-informed defense practices.

### Case Management
Structured logging and metadata enable audit trails, metrics, and post-incident review—critical for mature security programs.

### Skills Demonstrated
- YAML playbook design
- Event-driven architecture
- Python automation scripting
- CLI tool development
- Structured logging and observability

---

## Limitations & Future Work

### Current Limitations

| Limitation | Description |
|------------|-------------|
| **No real SIEM integration** | Events are loaded from static JSON files, not streamed from Splunk/Elastic/Sentinel |
| **Local execution only** | No API, no multi-user support, no distributed processing |
| **Simulated actions** | `run_command` executes locally; no real firewall/EDR/ticketing integrations |
| **No authentication** | No RBAC, audit logging of who ran what |
| **Single-threaded** | Events processed sequentially |

### Future Enhancement Ideas

- **REST API**: Expose endpoints for event ingestion and case queries
- **Webhook integrations**: Send alerts to Slack, Microsoft Teams, PagerDuty
- **Email notifications**: SMTP integration for escalation alerts
- **Richer actions**: 
  - `block_ip` → Firewall API integration
  - `isolate_host` → EDR API integration
  - `create_ticket` → Jira/ServiceNow integration
  - `lookup_ioc` → VirusTotal/AbuseIPDB enrichment
- **Conditional logic**: If/else branching in playbook steps
- **Parallel execution**: Run independent actions concurrently
- **Web UI**: Dashboard for case management and playbook editing
- **Metrics & reporting**: Track MTTD, MTTR, playbook effectiveness

---

## Project Structure

```
soar-lite-incident-playbooks/
├── engine/
│   ├── __init__.py
│   ├── soar_engine.py    # Main CLI and orchestration logic
│   └── actions.py        # Action handler implementations
├── playbooks/
│   ├── pb_auth_bruteforce.yml
│   ├── pb_priv_esc.yml
│   └── pb_web_sqli.yml
├── events/
│   └── sample_events.json
├── cases/                 # Generated case folders (gitignored)
├── requirements.txt
├── LICENSE
└── README.md
```

---

## License

MIT License - See [LICENSE](LICENSE) for details.

---

## Contributing

This is an educational project. Feel free to fork, experiment, and extend it for your own learning. Pull requests welcome for bug fixes or new action handlers!
