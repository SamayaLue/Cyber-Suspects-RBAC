[README.md](https://github.com/user-attachments/files/36268447/README.md)
# Securing Sensitive Information with Role-Based Access Control

Florida International University | Cybersecurity Capstone I | Fall 2026

**Team 22 – The Cyber Suspects**

Team members: Samaya Lue Foung (team leader), Jada Dhanaya Bharat, Joseph Anthony Carmona, Magno Dante Martinez, Marcel Villafane.

## Overview

This educational Python prototype demonstrates authentication, role-based authorization and security logging for a potential clinic environment. All sample accounts, passwords and resources are fictional demonstration data, not real patient information.

## Requirements and setup

Python 3.7 or later; no third-party packages are required. Download or clone the repository and open a terminal in its directory.

```sh
git clone https://github.com/SamayaLue/Cyber-Suspects-RBAC.git
cd Cyber-Suspects-RBAC
python rbac.py
```

Use `python3` instead of `python` if required by your operating system.

## Role permissions

| Role | Public | Internal | Confidential | Secret |
|---|---|---|---|---|
| Guest | Yes | No | No | No |
| Employee | Yes | Yes | No | No |
| Manager | Yes | Yes | Yes | No |
| Administrator | Yes | Yes | Yes | Yes |

## Security controls

- PBKDF2-HMAC-SHA256 password hashing with 200,000 iterations and random 16-byte salts.
- Cryptographically random session tokens and logout invalidation.
- Default-deny authorization and generic denial messages.
- JSON-lines audit logging of login and access decisions, including timestamps, outcomes and reasons. Successful logout is also logged.

The demo prints granted and denied requests and generates `access.log`. Repeated runs append to this file. Do not use the sample credentials in a real system or publish operational logs.

## Automated tests

```sh
python -m unittest -v test_rbac
```

The 18 tests cover authorized access, role restrictions, invalid credentials and sessions, logout, setup validation, denial messages and audit logging. All 18 passed in a local verification run on December 12, 2026. This result applies only to the tested conditions.

## Files

- `rbac.py`: implementation and demonstration.
- `test_rbac.py`: automated unit tests.
- `README.md`: setup, usage and limitations.
- `.gitignore`: excludes generated logs and Python cache files.

## Limitations and next steps

Users, resources and sessions are stored in memory. The prototype does not implement MFA, login rate limiting, automatic session expiration, tamper-resistant logging or clinic-specific emergency access. Future work should address these limitations, persistent storage, incident response, recovery and broader security testing. This prototype is not production-ready and has not been formally evaluated for HIPAA compliance.

## Repository

https://github.com/SamayaLue/Cyber-Suspects-RBAC
