# Security Log Analyzer

A Python-based security tool that analyzes server and application log files to identify suspicious events, authentication issues, and possible attack patterns.

This project is designed as a beginner-friendly cybersecurity portfolio project for learning log analysis, incident detection, and security operations workflows.

---

## Features

- Analyze one or more log files
- Detect failed login attempts
- Identify possible brute force activity
- Flag known bad IP addresses
- Detect suspicious HTTP status codes
- Detect web attack patterns such as:
  - Directory traversal
  - SQL injection attempts
  - Sensitive file access
  - WordPress admin probing
- Generate a JSON security report
- Display color-coded terminal alerts
- Customizable detection rules

---

## Technologies Used

- Python 3
- Colorama
- JSON rule configuration
- Regular expressions

---

## Project Structure

```text
security-log-analyzer/
├── log_analyzer.py
├── rules.json
├── requirements.txt
├── security_report.json
├── sample_logs/
│   ├── auth.log
│   └── web.log
└── README.md
```

---

## Installation

Clone the repository:

```bash
git clone https://github.com/CalebSecurity1998/security-log-analyzer.git
cd security-log-analyzer
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Usage

Analyze one sample log file:

```bash
python log_analyzer.py sample_logs/auth.log
```

Analyze multiple log files:

```bash
python log_analyzer.py sample_logs/auth.log sample_logs/web.log
```

Use a custom output file:

```bash
python log_analyzer.py sample_logs/auth.log sample_logs/web.log --output my_report.json
```

---

## Example Output

```text
SECURITY LOG ANALYSIS SUMMARY
============================================================
Total security events found: 24

Events by severity:
  HIGH: 8
  MEDIUM: 6
  LOW: 5
  CRITICAL: 5

Top source IPs:
  203.0.113.50: 10 log entries
  198.51.100.77: 4 log entries
```

---

## Detection Rules

Rules can be customized in `rules.json`.

```json
{
  "failed_login_keywords": ["failed login", "401", "permission denied"],
  "critical_keywords": ["unauthorized access", "/etc/shadow", "/etc/passwd"],
  "web_attack_patterns": ["../", "passwd", "' OR '1'='1", "union select", "<script>", "wp-admin"],
  "brute_force_threshold": 5,
  "suspicious_status_codes": ["401", "403", "404"],
  "known_bad_ips": ["203.0.113.50", "198.51.100.77"]
}
```

---

## What This Project Demonstrates

This project demonstrates practical skills in:

- Security log analysis
- Threat detection
- Identifying indicators of compromise
- Python scripting
- Security operations center workflows
- Incident response preparation
- Rule-based detection logic

---

## Security+ Relevance

This project aligns with CompTIA Security+ topics such as:

- Security monitoring
- Log analysis
- Indicators of compromise
- Authentication attacks
- Web application attacks
- Incident detection and response
- Security operations

---

## Future Improvements

Possible future upgrades:

- CSV report export
- Dashboard interface
- Severity filtering
- Timeline visualization
- Email alerts
- IP reputation lookups
- Support for Apache, Nginx, Linux auth, and Windows event logs
- Machine learning anomaly detection

---

## Author

Caleb DeBari

GitHub: [CalebSecurity1998](https://github.com/CalebSecurity1998)
