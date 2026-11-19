# Log Analysis and Attack Timeline

A beginner-friendly cybersecurity project that analyzes CSV security logs, applies simple detection rules, and creates a chronological attack timeline and incident report.

## Requirements
- Python 3.9 or newer
- No third-party packages required

## Project files
- `log_analyzer.py` — main analysis program
- `logs/sample_logs.csv` — fictional sample events for safe practice
- `output/` — generated reports appear here
- `tests/test_log_analyzer.py` — basic unit tests

## Quick start

1. Install Python 3.9+ from https://www.python.org/downloads/
2. Extract this ZIP file.
3. Open a terminal/Command Prompt in the extracted `log_analysis_attack_timeline` folder.
4. Run:

   ```bash
   python log_analyzer.py
   ```

5. Open the `output` folder. The program creates:
   - `attack_timeline.csv`
   - `suspicious_events.csv`
   - `incident_report.txt`

On Windows, `py log_analyzer.py` may be used instead of `python log_analyzer.py`.

## Analyze your own CSV file

The input CSV must include these columns:

`timestamp,source_ip,username,event_type,status`

Optional columns:
- `bytes_out` — outbound bytes as an integer; defaults to 0
- `hostname` — device or server name

Supported timestamp formats:
- `YYYY-MM-DD HH:MM:SS`
- `YYYY-MM-DDTHH:MM:SS`
- `YYYY-MM-DDTHH:MM:SSZ`

Example:

```bash
python log_analyzer.py --input logs/my_logs.csv --output-dir output
```

Customize the rules:

```bash
python log_analyzer.py --threshold 4 --window 15 --outbound-threshold 500000
```

- `--threshold`: failed logins required for a brute-force alert (default 5)
- `--window`: rolling time window in minutes (default 10)
- `--outbound-threshold`: bytes-out value that triggers a large-transfer alert (default 1,000,000)

## Detection rules
1. Possible brute force: threshold failed authentication attempts from one source IP in the configured rolling window.
2. Successful login after repeated failures: a success from the same IP within the configured window after enough failures.
3. Privilege-related event: `privilege_escalation`, `privilege_change`, or `admin_granted`.
4. Sensitive file access: successful `file_access` or `sensitive_file_access`.
5. Large outbound transfer: `bytes_out` at or above the configured threshold.
6. Malware alert: `malware_detected` or `malware_alert`.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Practical investigation steps
1. Run the tool on the provided fictional sample logs.
2. Open `suspicious_events.csv` and note the timestamps, source IP, user, rule, and severity.
3. Open `attack_timeline.csv` and reconstruct the sequence: repeated failed logins, successful login, privilege-related event, file access, and outbound transfer.
4. Check whether the events share the same source IP and account.
5. Write an analyst conclusion. State what the logs support and what remains unconfirmed.
6. Recommend defensive actions such as validating the account owner, reviewing MFA, checking endpoint telemetry, preserving evidence, and investigating outbound connections.

## Important limitations
- This is a learning/demo analyzer, not a production SIEM or an intrusion detector.
- IP addresses in the sample are documentation-only reserved ranges and all records are fictional.
- A rule match is an investigation lead, not proof of compromise.
- The simple correlation uses source IP and timestamps; production investigations should also correlate host IDs, session IDs, event IDs, identity-provider logs, and time zones.
- Do not upload sensitive organizational logs to an unapproved service. Follow your organization's authorization and data-handling policies.
