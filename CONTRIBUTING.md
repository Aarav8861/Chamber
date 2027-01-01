# Contributing to CHAMBER

Contributions, bug reports, and security test cases are welcome!

## Development Setup

1. Start local infrastructure:
   ```powershell
   docker compose up -d
   ```
2. Set up the Python sidecar environment:
   ```powershell
   cd sidecar
   python -m venv .venv
   .\.venv\Scripts\pip install -r requirements.txt
   cd ..
   ```
3. Run the verification suites before opening a pull request:
   ```powershell
   go vet ./...
   go test ./...
   cd sidecar
   .\.venv\Scripts\python.exe -m pytest -v
   ```

## Pull Request Guidelines

- Keep changes focused and small.
- Add unit or adversarial regression tests for any security guardrail, policy, or HITL change.
- Update `README.md` if you change configuration flags, endpoints, or setup steps.
- Never commit `.env` files, real API keys, or sensitive data.
- For vulnerability reports, follow [SECURITY.md](SECURITY.md) instead of opening a public issue or PR.
