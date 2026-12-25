# Examiner – Web Security Configuration Auditor

Examiner is a Python-based passive web security configuration auditing tool. It analyzes HTTP responses to identify missing security headers, inspect cookie security attributes, and detect server information disclosure.

## Features

- HTTP response and status code analysis
- Security header detection
- Cookie security attribute inspection (Secure, HttpOnly, SameSite)
- Server information disclosure checks
- Risk classification and scoring
- JSON report generation

## Technologies Used

- Python
- Requests
- JSON

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/Examiner.git
cd Examiner
```

Install dependencies:

```bash
pip install requests
```

## Usage

Run the program:

```bash
python main.py
```

Enter the website URL when prompted.

Examiner analyzes the HTTP response and generates a JSON report named `Examiner_report.json`.

## Risk Classification

The tool uses a preliminary scoring system to classify findings as Low, Medium, or High.

The score is based on selected missing security headers. It is an educational heuristic and does not represent a standardized vulnerability assessment.

## Limitations

- Performs passive HTTP response checks only.
- Does not exploit vulnerabilities or perform penetration testing.
- Results depend on the HTTP response received.
- Missing security headers do not necessarily indicate an exploitable vulnerability.

## Disclaimer

Use Examiner only on websites you own or have explicit permission to assess.

## Author

Alani Stany Tom
