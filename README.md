# CrackBench — Ethical Brute-Force Awareness Simulator

## Overview
CrackBench is an educational cybersecurity web application built with Python (Flask) that demonstrates how weak passwords are vulnerable to dictionary and brute-force attacks using real cryptographic hash comparison (MD5/SHA-1/SHA-256).

## Features
- Real-time hash generation & comparison
- Dictionary attack simulator with common password wordlist + leet/suffix mutations
- Brute-force keyspace simulator (digits, lowercase, alphanumeric)
- Password entropy & estimated crack time telemetry
- Mitigation dashboard & audit history log (`history.json`)

## Tech Stack
- Python 3
- Flask
- HTML5 / CSS3 / Vanilla JS
- Python `hashlib`, `itertools`, `json`

## How to Run
1. `pip install -r requirements.txt`
2. `python app.py`
3. Open `http://127.0.0.1:5000`

## Ethical Disclaimer
This tool runs only local offline simulations on user-provided test strings for cybersecurity awareness and education.
