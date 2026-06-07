# GuardianShield-CLI 🛡️

[![Security Status](https://img.shields.io/badge/Security-Audit--Passed-brightgreen.svg)](#)
[![Python Version](https://img.shields.io/badge/Python-3.6%2B-blue.svg)](#)
[![Dependencies](https://img.shields.io/badge/Dependencies-None%20%28StdLib%20Only%29-success.svg)](#)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](#)

An enterprise-grade, standard-library-only static analysis security utility built for DevOps pipelines and local development workflows. **GuardianShield-CLI** scans codebases for exposed secrets and high-risk security anti-patterns with zero external dependencies.

---

## Real-World Impact & DevSecOps Value

Exposed secrets (API keys, credentials, tokens) are one of the leading vectors for cloud infrastructure breaches. Modern DevSecOps teams require lightweight, fast, and dependency-free scanning tools that can be injected into any stage of a developer workflow—from pre-commit hooks to ephemeral CI/CD environments—without introducing external package-dependency risks. 

**GuardianShield-CLI** solves this by providing:
- **Zero-Dependency Security:** Standard-library-only execution ensures maximum portability and eliminates dependency supply chain attack vectors.
- **Fast Static Analysis:** High-performance regular expression matching detects keys and vulnerabilities instantly.
- **Actionable Risk Assessment:** Calculates a normalized safety score based on the volume and severity of findings.

---

## Installation & Setup

No installation dependencies are required. Simply clone the repository or copy `guardianshield.py` and run it:

```bash
# Clone the repository
git clone https://github.com/your-username/guardianshield-cli.git
cd guardianshield-cli

# Make the script executable (optional for Unix systems)
chmod +x guardianshield.py
```

To install as a local shell command:

```bash
pip install -e .
```

---

## Usage Guide

Run a basic scan in the current directory:

```bash
python guardianshield.py --path .
```

### Command-Line Arguments

| Flag | Argument | Description | Default |
|------|----------|-------------|---------|
| `--path` | `<path>` | Specify file or directory to scan. | `.` (Current directory) |
| `--export` | `<filename>` | Path/filename to save the JSON report. | `guardianshield_audit.json` |

### Example Output

```text
   ______                      __ _             __ __    __     _      __     __
  / ____/_  ______ ___________/ /(_)___ _____  / //_/   / /    (_)__  / /____/ /
 / / __/ / / / __ `/ ___/ __  // / __ `/ __ \/ ,<     / /    / / _ \/ / __  / / 
/ /_/ / /_/ / /_/ / /  / /_/ // / /_/ / / / / /| |   / /___ / /  __/ / /_/ /_/  
\____/\__,_/\__,_/_/   \__,_//_/\__,_/_/ /_/_/ |_|  /_____//_/\___/_/\__,_(_)   
                                                                                
                  --- Secure Coding & Secret Audit Engine ---

Initializing scan on: /path/to/project
Scanning...

======================================================================
 SCAN COMPLETE | Duration: 0.042s | Files Scanned: 12
======================================================================

 Repository Security Score: 85.0/100
 Status: GOOD (Minor issues found. Remediate recommended)

Detailed Findings:

 1. [CRITICAL] AWS API Key / Access Key ID
    File:     /path/to/project/config.py (Line 4)
    Evidence: AKIAIOSFODNN7*******
    Info:     Exposed credentials: AWS API Key / Access Key ID detected.

 2. [HIGH] Unsafe Dynamic Code Execution (eval)
    File:     /path/to/project/utils.py (Line 18)
    Evidence: eval(user_input)
    Info:     Use of 'eval()' can lead to arbitrary code execution if user input is evaluated.

======================================================================
✔ Security Audit exported successfully to: guardianshield_audit.json
```

---

## Open Source Roadmap

1. **Pre-Commit Integration:** Package as a native git pre-commit hook template.
2. **Entropy-Based Secret Detection:** Add Shannon entropy scanners to detect high-entropy random strings representing secrets not matched by explicit regexes.
3. **GitHub Actions / GitLab CI Plugin:** Package as a reusable marketplace container action.
4. **Interactive Dashboard:** Build a modern HTML reporter template.
