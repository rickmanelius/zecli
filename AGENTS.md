# AGENTS.md

Guidelines for coding agents and AI agents operating inside or calling `zecli`.

## Petty-Cash Safety Boundary (Pre-v1.0.0)

- Pre-v1.0.0 versions of `zecli` are strictly for **petty-cash amounts** (automated tests, agentic payment flows, nightly inference top-ups, and small transfers).
- **Never fund or transact sums above $100 with `zecli` until v1.0.0.**
- Soft per-wallet policies (`zecli policy set`) guard against script bugs and accidental overspending. Financial containment for autonomous agents in v0.1 relies on isolating each workflow in a small petty-cash wallet funded with only the amount you are willing to risk.

## Calling `zecli` from Scripts and AI Agents

- Always pass `--json` for machine parsing: `stdout` carries a single JSON envelope (`schema_version`, `ok`, `data` or `error`); diagnostics go to `stderr`.
- Never pass secrets as literal command-line arguments. Use OS keychain mode on desktop or `--password-file`, `--password-stdin`, or `ZECLI_PASSWORD` on headless hosts.
- Always preview value-moving actions with `--dry-run --json` before broadcasting when operating autonomously.
- Exit codes are stable:
  - `0`: success
  - `2`: usage or validation error
  - `3`: authentication or vault decryption error
  - `4`: wallet spending policy or `--max-zec` rejection
  - `5`: network, `lightwalletd`, or Near Intents quote/API error
  - `6`: wallet advisory file-lock contention

## Repository Engineering Invariants

- `#![forbid(unsafe_code)]` at crate root.
- Never shell out to external binaries over ambient `PATH` for cryptography, secrets, or clipboard operations.
- Keep wallet databases encrypted with bundled SQLCipher at rest; never store UFVKs, seeds, addresses, or memos in plaintext files.
- Keep Near Intents cleanly isolated under `src/swap/` behind `SwapProvider` so core Zcash commands work offline from Near Intents.
- Always use integer zatoshi arithmetic (`u64`) for balances, fees, and policy checks.
- Sanitize every network-sourced error string and memo before terminal output.
