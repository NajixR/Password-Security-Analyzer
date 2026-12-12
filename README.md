# Password Security & Breach Analyzer

A command-line Python tool for evaluating password strength, checking exposure against known breaches using k-anonymity, and generating random passwords.

## Features

- **Password Strength & Entropy Analysis:** Calculates estimated character-pool entropy and flags missing length, casing, digit, or symbol requirements.
- **Breach Lookup (k-Anonymity):** Hashes passwords locally with SHA-1 and queries the Have I Been Pwned range API (`https://api.pwnedpasswords.com/range/`) using only the first 5 characters of the hash (`Add-Padding: True`), comparing suffix matches in constant time with `secrets.compare_digest`.
- **Password Generator:** Generates passwords of a chosen length (minimum 8 characters) using Python's `secrets` module and `secrets.SystemRandom().shuffle`.
- **Masked Input:** Uses `getpass` when entering passwords so they are not echoed to the terminal.

## Setup & Usage

1. **Create and activate a virtual environment:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
2. **Install the singular dependency:**
   ```powershell
   pip install requests
3. **Run the program:**
  ```powershell
   python app.py
