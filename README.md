# Security Log Analyzer

A Python-based cybersecurity tool that analyzes server and application log files to identify suspicious activity, authentication failures, and potential security threats.

This project demonstrates practical security monitoring concepts including log analysis, brute force detection, suspicious IP tracking, and web attack pattern identification using Python.

---

## Features

* Analyze one or multiple log files
* Detect failed login attempts
* Identify possible brute force attacks
* Detect suspicious HTTP status codes
* Detect known attack patterns
* Flag known malicious IP addresses
* Generate JSON security reports
* Color-coded terminal alerts
* Customizable detection rules
* Includes sample authentication and web logs

---

## Technologies Used

* Python 3
* Colorama
* JSON
* Regular Expressions (Regex)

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

### Analyze a Single Log File

```bash
python log_analyzer.py sample_logs/auth.log
```

---

### Analyze Multiple Log Files

```bash
python log_analyzer.py sample_logs/auth.log sample_logs/web.log
```

---

### Export Results to a Custom Report

```bash
python log_analyzer.py sample_logs/auth.log sample_logs/web.log --output my_report.json
```

---

## Detection Capabilities

### Failed Login Detection

Identifies authentication failures and repeated unsuccessful login attempts.

---

### Brute Force Detection

Detects excessive failed logins from the same IP address that may indicate brute force activity.

---

### Web Attack Pattern Detection

Flags possible web attacks including:

* SQL Injection
* Directory Traversal
* Sensitive File Access Attempts
* WordPress Admin Probing
* Malicious Query Strings

---

### Known Bad IP Detection

Alerts when activity originates from IP addresses listed in the rules configuration.

---

### Suspicious HTTP Status Codes

Monitors suspicious server responses such as:

* 401 Unauthorized
* 403 Forbidden
* 404 Probing Activity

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

## Rules Configuration

Detection rules can be customized in `rules.json`.

Example:

```json
{
  "failed_login_keywords": ["failed login", "401", "permission denied"],
  "critical_keywords": ["unauthorized access", "/etc/shadow", "/etc/passwd"],
  "web_attack_patterns": [
    "../",
    "passwd",
    "' OR '1'='1",
    "union select",
    "<script>",
    "wp-admin"
  ],
  "brute_force_threshold": 5,
  "suspicious_status_codes": ["401", "403", "404"],
  "known_bad_ips": ["203.0.113.50", "198.51.100.77"]
}
```

---

## Educational Purpose

This project was created for educational and portfolio purposes to demonstrate:

* Security event monitoring
* Threat detection techniques
* Log analysis workflows
* Security operations concepts
* Python cybersecurity scripting
* Incident response preparation

---

## Security+ Relevance

This project aligns with several CompTIA Security+ objectives including:

* Security monitoring
* Indicators of compromise
* Authentication security
* Threat detection
* Security operations
* Incident response
* Web application attack identification

---

## Future Improvements

Potential future enhancements:

* GUI dashboard
* CSV and PDF report export
* Email alerting
* Threat intelligence integration
* SIEM-style event correlation
* Real-time log monitoring
* Machine learning anomaly detection
* Windows Event Log support
* Apache/Nginx parser support

---

## Author

Caleb DeBari

GitHub: [GitHub Profile](https://github.com/CalebSecurity1998?utm_source=chatgpt.com)
