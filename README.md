# Log Analyzer (Python CLI)

A simple command-line log analysis tool written in Python.
It analyzes authentication-style logs and highlights suspicious activity.

This project is intentionally built in **three levels**:
- easy – basic parsing and counting
- medium – pattern detection
- hard – security-focused analysis

---

## Features

- CLI-based (no GUI, no fluff)
- Clean Python package structure
- Multiple analysis levels
- JSON output (easy to extend)
- Testable and modular

---

## Project Structure

```

log-analyzer/
├── log_analyzer/
│   ├── **main**.py
│   ├── easy.py
│   ├── medium.py
│   ├── hard.py
│   └── **init**.py
├── samples/
│   └── sample_auth.log
├── tests/
│   └── test_easy.py
├── pyproject.toml
└── README.md

````

---

## Usage

Run using Python module execution:

```bash
python -m log_analyzer <easy|medium|hard> <logfile>
````

### Example

```bash
python -m log_analyzer easy samples/sample_auth.log
```

### Output

```json
{
    "total_lines": 120,
    "failed_logins": 14,
    "unique_ips": 6
}
```

---

## Requirements

* Python 3.10+
* No external dependencies (standard library only)

---

## Why this project exists

This tool was built to:

* practice real-world Python packaging
* understand CLI design
* simulate basic security log analysis
* prepare for junior Python / cybersecurity roles

````
