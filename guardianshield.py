#!/usr/bin/env python3
"""
GuardianShield-CLI
An enterprise-grade, standard-library-only repository security scanner.
Scans codebases for exposed secrets and insecure code patterns.
"""

import os
import sys
import re
import time
import json
import argparse
import math

# --- Ascii Art Dashboard & Styling ---
BANNER = r"""
   ______                      __ _             __ __    __     _      __     __
  / ____/_  ______ ___________/ /(_)___ _____  / //_/   / /    (_)__  / /____/ /
 / / __/ / / / __ `/ ___/ __  // / __ `/ __ \/ ,<     / /    / / _ \/ / __  / / 
/ /_/ / /_/ / /_/ / /  / /_/ // / /_/ / / / / /| |   / /___ / /  __/ / /_/ /_/  
\____/\__,_/\__,_/_/   \__,_//_/\__,_/_/ /_/_/ |_|  /_____//_/\___/_/\__,_(_)   
                                                                                
                  --- Secure Coding & Secret Audit Engine ---
"""

COLOR_RESET = "\033[0m"
COLOR_RED = "\033[91m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_BLUE = "\033[94m"
COLOR_CYAN = "\033[96m"
COLOR_BOLD = "\033[1m"

def supports_color():
    """Returns True if the terminal supports color output."""
    plat = sys.platform
    supported_platform = plat != 'win32' or 'ANSICON' in os.environ
    is_a_tty = hasattr(sys.stdout, 'isatty') and sys.stdout.isatty()
    return supported_platform and is_a_tty

# Initialize empty color codes if stdout doesn't support them
if not supports_color():
    COLOR_RESET = ""
    COLOR_RED = ""
    COLOR_GREEN = ""
    COLOR_YELLOW = ""
    COLOR_BLUE = ""
    COLOR_CYAN = ""
    COLOR_BOLD = ""

# --- Configuration & Signatures ---
SECRET_PATTERNS = {
    "AWS API Key / Access Key ID": re.compile(r"\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
    "AWS Secret Access Key": re.compile(r"\b[A-Za-z0-9/+=]{40}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z-_]{35}\b"),
    "GitHub Personal Access Token": re.compile(r"\bghp_[a-zA-Z0-9]{36}\b"),
    "Private Key (Generic)": re.compile(r"-----BEGIN [A-Z]+ PRIVATE KEY-----"),
    "Generic Secret / Password Assignment": re.compile(r"\b(password|passwd|secret|api_key|apikey|token|credential|db_pass)\s*=\s*['\"][A-Za-z0-9\-_.!@#$%^&*()+=]{8,}\b", re.IGNORECASE)
}

VULN_PATTERNS = {
    "Unsafe Dynamic Code Execution (eval)": {
        "pattern": re.compile(r"\beval\s*\("),
        "severity": "HIGH",
        "description": "Use of 'eval()' can lead to arbitrary code execution if user input is evaluated."
    },
    "Unsafe Dynamic Code Execution (exec)": {
        "pattern": re.compile(r"\bexec\s*\("),
        "severity": "HIGH",
        "description": "Use of 'exec()' dynamically runs arbitrary Python code, presenting severe risk."
    },
    "Hardcoded SQL / Potential SQL Injection": {
        "pattern": re.compile(r"\bSELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*%=.*", re.IGNORECASE),
        "severity": "MEDIUM",
        "description": "Detected dynamic string formatting inside a SQL query pattern. Use parameterized queries."
    },
    "Disabled SSL Verification": {
        "pattern": re.compile(r"\bverify\s*=\s*(False|None)\b", re.IGNORECASE),
        "severity": "HIGH",
        "description": "SSL verification is disabled, exposing connections to Man-In-The-Middle (MITM) attacks."
    },
    "Insecure Cryptographic Hashing (MD5/SHA1)": {
        "pattern": re.compile(r"\bhashlib\.(md5|sha1)\s*\(", re.IGNORECASE),
        "severity": "LOW",
        "description": "MD5 and SHA-1 are cryptographically broken; use SHA-256 or stronger."
    },
    "Unsafe Deserialization (pickle)": {
        "pattern": re.compile(r"\bpickle\.loads\s*\("),
        "severity": "HIGH",
        "description": "Deserialization of untrusted data using pickle can run arbitrary payload code."
    }
}

# Severity weights for mathematical scoring
SEVERITY_WEIGHTS = {
    "CRITICAL": 25.0,
    "HIGH": 15.0,
    "MEDIUM": 8.0,
    "LOW": 3.0
}

# --- Core Scan Logic ---
class GuardianShieldScanner:
    def __init__(self, target_path, exclude_dirs=None):
        self.target_path = os.path.abspath(target_path)
        self.exclude_dirs = exclude_dirs or [".git", "node_modules", "venv", ".venv", "__pycache__", "build", "dist"]
        self.results = []
        self.stats = {
            "files_scanned": 0,
            "total_issues": 0,
            "secrets_found": 0,
            "vulnerabilities_found": 0,
            "duration_seconds": 0.0
        }

    def is_text_file(self, filepath):
        """Check if a file is a text file by inspecting its header bytes."""
        try:
            with open(filepath, 'tr') as f:
                f.read(1024)
                return True
        except UnicodeDecodeError:
            return False
        except Exception:
            return False

    def scan(self):
        start_time = time.time()
        
        if os.path.isfile(self.target_path):
            self.scan_file(self.target_path)
        elif os.path.isdir(self.target_path):
            for root, dirs, files in os.walk(self.target_path):
                # Prune excluded directories
                dirs[:] = [d for d in dirs if d not in self.exclude_dirs]
                for filename in files:
                    filepath = os.path.join(root, filename)
                    # Don't scan ourselves or the output file
                    if "guardianshield.py" in filename or "guardianshield_audit.json" in filename:
                        continue
                    if self.is_text_file(filepath):
                        self.scan_file(filepath)
        
        self.stats["duration_seconds"] = round(time.time() - start_time, 4)
        return self.results

    def scan_file(self, filepath):
        self.stats["files_scanned"] += 1
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except Exception as e:
            # Silently skip unreadable files
            return

        for line_num, line in enumerate(lines, 1):
            stripped_line = line.strip()
            # 1. Scan for secrets
            for secret_type, pattern in SECRET_PATTERNS.items():
                match = pattern.search(stripped_line)
                if match:
                    # Obfuscate secret for safety in report
                    raw_match = match.group(0)
                    obfuscated = raw_match[:4] + "*" * (len(raw_match) - 8) + raw_match[-4:] if len(raw_match) > 8 else "****"
                    self.results.append({
                        "file": filepath,
                        "line": line_num,
                        "type": "Secret Leak",
                        "name": secret_type,
                        "severity": "CRITICAL",
                        "evidence": obfuscated,
                        "description": f"Exposed credentials: {secret_type} detected."
                    })
                    self.stats["secrets_found"] += 1
                    self.stats["total_issues"] += 1

            # 2. Scan for vulnerability patterns
            for vuln_name, detail in VULN_PATTERNS.items():
                if detail["pattern"].search(stripped_line):
                    # Exclude dynamic pattern definition strings within this file
                    if "SECRET_PATTERNS" in line or "VULN_PATTERNS" in line:
                        continue
                    self.results.append({
                        "file": filepath,
                        "line": line_num,
                        "type": "Vulnerability Pattern",
                        "name": vuln_name,
                        "severity": detail["severity"],
                        "evidence": stripped_line[:100],
                        "description": detail["description"]
                    })
                    self.stats["vulnerabilities_found"] += 1
                    self.stats["total_issues"] += 1

    def calculate_security_score(self):
        """
        Calculates a mathematical Repository Security Score out of 100.
        Uses a weighted subtraction based on findings, scaled against the volume of codebase files.
        """
        if self.stats["files_scanned"] == 0:
            return 100.0

        total_penalty = 0.0
        for issue in self.results:
            severity = issue["severity"]
            weight = SEVERITY_WEIGHTS.get(severity, 5.0)
            total_penalty += weight

        # Soft logarithmic normalization based on files scanned to avoid massive drop off in large projects
        scaling_factor = math.log1p(self.stats["files_scanned"])
        final_penalty = total_penalty / scaling_factor

        score = 100.0 - final_penalty
        return max(0.0, round(score, 2))

# --- Report Output Formatter ---
def display_results(results, score, stats):
    print(f"\n{COLOR_BOLD}{COLOR_CYAN}======================================================================{COLOR_RESET}")
    print(f" {COLOR_BOLD}SCAN COMPLETE{COLOR_RESET} | Duration: {stats['duration_seconds']}s | Files Scanned: {stats['files_scanned']}")
    print(f"{COLOR_BOLD}{COLOR_CYAN}======================================================================{COLOR_RESET}")
    
    score_color = COLOR_GREEN
    if score < 50.0:
        score_color = COLOR_RED
    elif score < 85.0:
        score_color = COLOR_YELLOW

    print(f"\n {COLOR_BOLD}Repository Security Score: {score_color}{score}/100{COLOR_RESET}")
    
    # Simple score evaluation
    if score == 100.0:
        print(f" Status: {COLOR_GREEN}EXCELLENT (No vulnerabilities or secrets detected){COLOR_RESET}\n")
    elif score >= 85.0:
        print(f" Status: {COLOR_YELLOW}GOOD (Minor issues found. Remediate recommended){COLOR_RESET}\n")
    else:
        print(f" Status: {COLOR_RED}CRITICAL (High risk concerns or active secret leaks detected){COLOR_RESET}\n")

    if results:
        print(f"{COLOR_BOLD}Detailed Findings:{COLOR_RESET}")
        for idx, result in enumerate(results, 1):
            sev_color = COLOR_RED if result["severity"] in ["CRITICAL", "HIGH"] else (COLOR_YELLOW if result["severity"] == "MEDIUM" else COLOR_BLUE)
            print(f"\n {idx}. [{sev_color}{result['severity']}{COLOR_RESET}] {COLOR_BOLD}{result['name']}{COLOR_RESET}")
            print(f"    File:     {result['file']} (Line {result['line']})")
            print(f"    Evidence: {COLOR_YELLOW}{result['evidence'].strip()}{COLOR_RESET}")
            print(f"    Info:     {result['description']}")
    else:
        print(f"{COLOR_GREEN}[+] Clean bill of health! No security issues or secret exposures identified.{COLOR_RESET}")
    print(f"\n{COLOR_BOLD}{COLOR_CYAN}======================================================================{COLOR_RESET}\n")

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="GuardianShield-CLI: A lightweight security standard library static analysis utility."
    )
    parser.add_argument(
        "--path", 
        type=str, 
        default=".", 
        help="Path to the directory or file to scan (default: current directory)"
    )
    parser.add_argument(
        "--export", 
        type=str, 
        nargs='?', 
        const="guardianshield_audit.json", 
        help="Filename to save the JSON format report (default: guardianshield_audit.json)"
    )
    args = parser.parse_args()

    if not os.path.exists(args.path):
        print(f"{COLOR_RED}Error: Target path '{args.path}' does not exist.{COLOR_RESET}")
        sys.exit(1)

    print(f"Initializing scan on: {COLOR_BOLD}{os.path.abspath(args.path)}{COLOR_RESET}\nScanning...")
    
    scanner = GuardianShieldScanner(args.path)
    findings = scanner.scan()
    score = scanner.calculate_security_score()
    
    display_results(findings, score, scanner.stats)

    # Save to JSON if requested
    export_path = args.export
    if export_path:
        report_data = {
            "tool": "GuardianShield-CLI",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "security_score": score,
            "statistics": scanner.stats,
            "findings": findings
        }
        try:
            with open(export_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=4)
            print(f"{COLOR_GREEN}[+] Security Audit exported successfully to: {COLOR_BOLD}{export_path}{COLOR_RESET}")
        except Exception as e:
            print(f"{COLOR_RED}Error exporting report: {e}{COLOR_RESET}")

if __name__ == "__main__":
    main()
