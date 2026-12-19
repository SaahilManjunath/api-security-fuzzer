# API Security Fuzzer

A small, honest API security fuzzer: point it at **one endpoint you own or are
authorised to test**, and it mutates one thing at a time from a known-good
baseline request, so every finding points at a specific weakness.

![CI](https://github.com/SaahilManjunath/api-security-fuzzer/actions/workflows/ci.yml/badge.svg)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white) ![Pytest](https://img.shields.io/badge/Pytest-7%20tests-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white) ![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

![API fuzzer terminal output](assets/terminal.svg)

## What it checks

| Check | Weakness it looks for |
| :--- | :--- |
| `missing-auth` | Endpoint returns 2xx with the Authorization header removed |
| `tampered-token` | Modified bearer token still accepted (broken signature validation) |
| `idor` | Neighbouring object IDs (`/users/1` → `/users/2`) return records |
| `method-tampering` | Undocumented PUT/PATCH/DELETE succeed on a read endpoint |
| `type-confusion` | Wrong-typed JSON fields crash the server (5xx) instead of validating |
| `security-headers` | Missing HSTS / X-Content-Type-Options / Cache-Control |

```mermaid
flowchart LR
    A[Baseline request] --> B[Allow-list guard]
    B --> C[Mutate one thing<br/>auth · ID · method · types]
    C --> D[Compare response]
    D --> E[Findings report<br/>Markdown / JSON]
```

## Safety first

The fuzzer **refuses to run** against any host not passed via `--allow-host`.
That is deliberate: only test systems you own or have written permission to test.

## Quick start

```bash
pip install -r requirements.txt

# 1. Start the deliberately vulnerable demo API (local only)
pip install flask && python examples/vulnerable_api.py

# 2. Fuzz it
python -m fuzzer --url http://localhost:8000/api/users/1 \
    --allow-host localhost \
    --header "Authorization: Bearer demo-token-1234"
```

Sample output:

```markdown
# API Fuzz Report — http://localhost:8000/api/users/1
Requests sent: 8 · Findings: 7

## [HIGH] Endpoint responds without authentication
## [HIGH] Tampered token accepted
## [MEDIUM] Neighbouring object ID 2 accessible
## [MEDIUM] Undocumented method DELETE succeeded
## [INFO] HSTS not set
```

Use `--format json --out report.json` for machine-readable output. Exit code is
non-zero when high/medium findings exist, so it can gate a CI pipeline.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

Checks are unit-tested against a fake client — no network needed.

## Limitations

- One endpoint per run; no crawling or OpenAPI import yet.
- Findings are signals, not proof — IDOR results need manual confirmation that
  the neighbouring record is not yours.
- No rate-limit or injection (SQLi/XSS) payloads yet.

## Roadmap

- [ ] OpenAPI/Swagger import to fuzz every documented endpoint
- [ ] Rate-limit check on auth endpoints
- [ ] Injection payload sets (SQLi, NoSQLi, SSTI)
- [ ] HTML report

## License

MIT
