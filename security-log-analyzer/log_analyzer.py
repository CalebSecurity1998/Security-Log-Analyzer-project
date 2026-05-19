#!/usr/bin/env python3
"""
Security Log Analyzer

Analyzes server or application log files to identify security-related events
and anomalies.

Features:
- Failed login detection
- Brute force detection
- Suspicious keyword detection
- Web attack pattern detection
- Known bad IP detection
- Summary reporting
- JSON report export

Run:
    python log_analyzer.py sample_logs/auth.log
    python log_analyzer.py sample_logs/auth.log sample_logs/web.log
"""

import argparse
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from colorama import Fore, Style, init

init(autoreset=True)

DEFAULT_RULES = Path("rules.json")
DEFAULT_REPORT = Path("security_report.json")


class SecurityLogAnalyzer:
    def __init__(self, rules_path=DEFAULT_RULES):
        self.rules = self.load_rules(rules_path)
        self.events = []
        self.ip_counter = Counter()
        self.failed_login_counter = Counter()
        self.severity_counter = Counter()

    def load_rules(self, rules_path):
        if not Path(rules_path).exists():
            raise FileNotFoundError(f"Rules file not found: {rules_path}")

        with open(rules_path, "r", encoding="utf-8") as file:
            return json.load(file)

    def extract_ip(self, line):
        match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        return match.group(0) if match else "unknown"

    def add_event(self, severity, event_type, message, source_file, line_number, raw_log, ip_address="unknown"):
        event = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "severity": severity,
            "event_type": event_type,
            "message": message,
            "source_file": source_file,
            "line_number": line_number,
            "ip_address": ip_address,
            "raw_log": raw_log.strip()
        }

        self.events.append(event)
        self.severity_counter[severity] += 1

    def analyze_line(self, line, source_file, line_number):
        lower_line = line.lower()
        ip_address = self.extract_ip(line)

        if ip_address != "unknown":
            self.ip_counter[ip_address] += 1

        self.detect_known_bad_ip(line, source_file, line_number, ip_address)
        self.detect_failed_login(line, lower_line, source_file, line_number, ip_address)
        self.detect_critical_keywords(line, lower_line, source_file, line_number, ip_address)
        self.detect_web_attack_patterns(line, lower_line, source_file, line_number, ip_address)
        self.detect_suspicious_status_codes(line, source_file, line_number, ip_address)

    def detect_known_bad_ip(self, line, source_file, line_number, ip_address):
        known_bad_ips = set(self.rules.get("known_bad_ips", []))

        if ip_address in known_bad_ips:
            self.add_event(
                "HIGH",
                "Known Bad IP",
                f"Traffic or activity from known bad IP {ip_address}",
                source_file,
                line_number,
                line,
                ip_address
            )

    def detect_failed_login(self, line, lower_line, source_file, line_number, ip_address):
        keywords = [keyword.lower() for keyword in self.rules.get("failed_login_keywords", [])]

        if any(keyword in lower_line for keyword in keywords):
            self.failed_login_counter[ip_address] += 1

            self.add_event(
                "MEDIUM",
                "Failed Login",
                f"Failed login or authentication issue detected from {ip_address}",
                source_file,
                line_number,
                line,
                ip_address
            )

    def detect_critical_keywords(self, line, lower_line, source_file, line_number, ip_address):
        keywords = [keyword.lower() for keyword in self.rules.get("critical_keywords", [])]

        for keyword in keywords:
            if keyword in lower_line:
                self.add_event(
                    "CRITICAL",
                    "Critical Security Keyword",
                    f"Critical security keyword detected: {keyword}",
                    source_file,
                    line_number,
                    line,
                    ip_address
                )

    def detect_web_attack_patterns(self, line, lower_line, source_file, line_number, ip_address):
        patterns = [pattern.lower() for pattern in self.rules.get("web_attack_patterns", [])]

        for pattern in patterns:
            if pattern in lower_line:
                self.add_event(
                    "HIGH",
                    "Web Attack Pattern",
                    f"Possible web attack pattern detected: {pattern}",
                    source_file,
                    line_number,
                    line,
                    ip_address
                )

    def detect_suspicious_status_codes(self, line, source_file, line_number, ip_address):
        status_codes = set(self.rules.get("suspicious_status_codes", []))

        parts = line.split()
        for part in parts:
            if part in status_codes:
                self.add_event(
                    "LOW",
                    "Suspicious HTTP Status",
                    f"Suspicious HTTP status code detected: {part}",
                    source_file,
                    line_number,
                    line,
                    ip_address
                )

    def detect_brute_force(self):
        threshold = self.rules.get("brute_force_threshold", 5)

        for ip_address, count in self.failed_login_counter.items():
            if count >= threshold:
                self.add_event(
                    "CRITICAL",
                    "Possible Brute Force",
                    f"Possible brute force attack from {ip_address}: {count} failed login events",
                    "summary-analysis",
                    0,
                    f"{count} failed login events",
                    ip_address
                )

    def analyze_file(self, file_path):
        path = Path(file_path)

        if not path.exists():
            print(f"{Fore.RED}File not found: {file_path}{Style.RESET_ALL}")
            return

        with open(path, "r", encoding="utf-8", errors="ignore") as file:
            for line_number, line in enumerate(file, start=1):
                self.analyze_line(line, str(path), line_number)

    def analyze_files(self, file_paths):
        for file_path in file_paths:
            print(f"{Fore.CYAN}Analyzing {file_path}...{Style.RESET_ALL}")
            self.analyze_file(file_path)

        self.detect_brute_force()

    def print_summary(self):
        print("\n" + "=" * 60)
        print(f"{Fore.GREEN}SECURITY LOG ANALYSIS SUMMARY{Style.RESET_ALL}")
        print("=" * 60)

        print(f"Total security events found: {len(self.events)}")

        if self.severity_counter:
            print("\nEvents by severity:")
            for severity, count in self.severity_counter.most_common():
                print(f"  {severity}: {count}")

        if self.ip_counter:
            print("\nTop source IPs:")
            for ip_address, count in self.ip_counter.most_common(5):
                print(f"  {ip_address}: {count} log entries")

        if self.failed_login_counter:
            print("\nFailed login counts:")
            for ip_address, count in self.failed_login_counter.most_common():
                print(f"  {ip_address}: {count}")

        print("\nFlagged events:")
        for event in self.events:
            color = {
                "LOW": Fore.BLUE,
                "MEDIUM": Fore.YELLOW,
                "HIGH": Fore.RED,
                "CRITICAL": Fore.MAGENTA
            }.get(event["severity"], Fore.WHITE)

            print(
                f"{color}[{event['severity']}] {event['event_type']} | "
                f"{event['ip_address']} | {event['message']}{Style.RESET_ALL}"
            )

    def export_report(self, output_path=DEFAULT_REPORT):
        report = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "total_events": len(self.events),
            "severity_summary": dict(self.severity_counter),
            "top_ips": dict(self.ip_counter.most_common(10)),
            "failed_login_summary": dict(self.failed_login_counter),
            "events": self.events
        }

        with open(output_path, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)

        print(f"\n{Fore.GREEN}Report saved to {output_path}{Style.RESET_ALL}")


def parse_args():
    parser = argparse.ArgumentParser(description="Analyze logs for suspicious security events.")
    parser.add_argument("logs", nargs="+", help="One or more log files to analyze")
    parser.add_argument("--rules", default=str(DEFAULT_RULES), help="Path to rules JSON file")
    parser.add_argument("--output", default=str(DEFAULT_REPORT), help="Output JSON report path")
    return parser.parse_args()


def main():
    args = parse_args()

    analyzer = SecurityLogAnalyzer(args.rules)
    analyzer.analyze_files(args.logs)
    analyzer.print_summary()
    analyzer.export_report(args.output)


if __name__ == "__main__":
    main()
