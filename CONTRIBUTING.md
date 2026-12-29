# Contributing to pqc_scanner

Bug reports, false positives, missed detections and new rules are all welcome.
For a large change, please open an issue first so we can agree on the approach.

## Set up

Needs Python 3.11 or newer.

```bash
git clone https://github.com/Opeyemi01-del/pqc_scanner.git
cd pqc_scanner
python -m venv .venv
.venv\Scripts\Activate.ps1     # Windows
source .venv/bin/activate      # macOS or Linux
python -m pip install -e . pytest
python -m pytest
```

## Add a detection rule

1. Add a block to `pqc_scanner/rules.toml` with `category`
   (`quantum-vulnerable` or `classically-weak`), `severity`
   (4 = broken today, 3 = broken by quantum, 2 = weak), `pattern` and
   `remediation`. Patterns ignore upper and lower case.
2. To detect it in Python files too, add the call to `PYTHON_CALLS` in
   `pqc_scanner/__init__.py`.
3. Add a test in `test_scanner.py` with a line the rule should catch.

## Pull requests

- Keep each pull request to one change.
- Make sure `python -m pytest` passes.

## Safety

Test only on code you own or have permission to scan, or on public code within
its licence. Do not probe other people's servers beyond a normal TLS handshake.
Never include real private keys or other secrets in an issue or pull request.