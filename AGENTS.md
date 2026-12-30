# AGENTS.md

Guidelines for coding agents and AI agents building, testing, or calling `zecli`.

## Petty-Cash Safety Boundary (Pre-v1.0.0)

- Pre-v1.0.0 versions of `zecli` are strictly for **petty-cash amounts** (automated tests, agentic payment flows, nightly inference top-ups, and small transfers).
- **Never fund or transact sums above $100 with `zecli` until v1.0.0.**
- Soft per-wallet policies (`zecli policy set`) guard against script bugs and accidental overspending. Financial containment for autonomous agents before v1.0.0 relies on isolating each workflow in a small petty-cash wallet funded with only the amount you are willing to risk (or using a watch-only UFVK wallet via `zecli wallet import-ufvk` for read-only monitoring).

## Building and Testing This Repo

### Toolchain and OS Prerequisites

- **Rust toolchain:** Rust `>= 1.91` (Cargo `edition = "2024"`). If `rustup` has an older default toolchain active, run `rustup update stable` or select a `>= 1.91` toolchain explicitly (for example `cargo +1.99.0 ...`).
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).
- **Linux (Ubuntu / Debian):** Install system D-Bus headers required by `keyring` (`libdbus-sys`):
  ```bash
  sudo apt-get update && sudo apt-get install -y libdbus-1-dev pkg-config
  ```
- **Windows:** MSVC Build Tools and **Strawberry Perl** (`C:\Strawberry\perl\bin`) ahead of MSYS2/Git Bash Perl on `PATH`. `rusqlite` builds vendored OpenSSL (`openssl-src`) for SQLCipher, and MSYS2 Perl lacks `Locale::Maketext::Simple`. Run `cargo` from PowerShell (`pwsh`) rather than Git Bash.

### Build Notes

- `[profile.dev]` and `[profile.dev.package."*"]` set `opt-level = 3` so Orchard/Halo2 proving in integration tests completes in seconds instead of minutes. Expect the first clean build to take roughly 2 minutes while vendored OpenSSL, SQLCipher, and `librustzcash` compile.
- Optional embedded Arti Tor support lives behind `--features embedded-tor`.

### Exact Verification Commands (Matches `.github/workflows/ci.yml`)

Run all five checks before opening a PR or claiming a change is ready:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo clippy --all-targets --features embedded-tor -- -D warnings
cargo test --features embedded-tor --test tor_transport
```

## Repository Layout

- `src/main.rs`: Minimal async binary entrypoint delegating to `zecli::run_from_args`.
- `src/lib.rs`: Top-level CLI dispatch, JSON envelope rendering, and exit-code mapping (`#![forbid(unsafe_code)]`).
- `src/cli.rs`: `clap` argument structs and subcommands (`wallet`, `sync`, `status`, `balance`, `address`, `send`, `shield`, `history`, `tx`, `policy`, `config`, `backend`, `envelope`, `pczt`, `swap`).
- `src/config.rs`: Network parameters, URL validation, global `config.json`, endpoint precedence, and backend mode resolution.
- `src/output.rs`: Deterministic `schema_version: "1"` JSON envelopes (`JsonMeta`) and exact integer zatoshi formatting/parsing.
- `src/sanitize.rs`: ANSI/OSC/control-character sanitization for all untrusted server errors and memos.
- `src/fs_security.rs`: Symlink rejection, `0700`/`0600` POSIX permissions, macOS Time Machine xattr exclusion, and Windows protected owner-only NTFS DACLs.
- `src/secret/`: `XChaCha20-Poly1305` AEAD vault (`vault.rs`), OS keychain adapter (`keychain.rs`), and headless password-file/stdin/env credential resolution (`headless.rs`).
- `src/storage/`: SQLCipher-encrypted `WalletDb` setup (`db.rs`), `ext_zecli_*` migrations (`migrations.rs`), `wallets.json` discovery index (`index.rs`), and advisory file locks (`lock.rs`).
- `src/wallet/`: Wallet creation/import/import-ufvk/delete (`lifecycle.rs`), parent/child petty-cash envelope orchestration (`envelope.rs`), shielded/transparent address derivation (`address.rs`), transaction history (`history.rs`), and recovery display (`recovery.rs`).
- `src/sync/`: Compact-block gRPC sync (`mod.rs`, `lwd.rs`, `scanner.rs`, `transparent.rs`, `enhance.rs`), Zebra/Zaino backend classification and `librustzcash` upgrade tracking (`backend.rs`), direct Zebra JSON-RPC adapter (`zebra.rs`), SOCKS5h proxy (`proxy.rs`), and optional embedded Arti Tor (`tor.rs`).
- `src/send/`: Dry-run transfer planning and fee verification (`builder.rs`), Orchard proving/signing and broadcast (`broadcast.rs`), and two-phase ZIP-374 PCZT plan-and-sign workflow + `PcztSigner` boundary (`pczt.rs`).
- `src/policy/`: Optional per-wallet soft spending limits (`rules.rs`) and rolling 24h spend ledger (`ledger.rs`).
- `src/swap/`: Decoupled `SwapProvider` trait (`mod.rs`), provider registry and CLI selection (`registry.rs`), Near Intents 1Click client (`near_intents.rs`), Near Intents Confidential Intents private-shard session client and opt-in fallback (`confidential.rs`), and outbound/inbound swap execution (`executor.rs`).
- `packaging/` and `.github/workflows/release.yml`: 5-target release workflow, SHA-256 checksums, SLSA attestations, crates.io publishing, and Homebrew/Scoop/Winget manifest templates (`packaging/update-manifests.sh`).
- `tests/`: Integration and contract suites (`cli_contract.rs`, `backend_adapters.rs`, `envelope_orchestration.rs`, `pczt_workflow.rs`, `confidential_and_providers.rs`, `sync_hardening.rs`, `wallet_lifecycle.rs`, `send_flows.rs`, `policy_guardrails.rs`, `secret_vault.rs`, `storage_security.rs`, `near_intents_swap.rs`, `tor_transport.rs`, `packaging_contract.rs`).

## Release and Packaging Checklist

1. Bump `version` in `Cargo.toml` and refresh `Cargo.lock`.
2. Verify all CI checks locally (including `tests/packaging_contract.rs`).
3. Test `.github/workflows/release.yml` via `workflow_dispatch` (`publish_release: false`) to verify all 5 targets build cleanly (especially `x86_64-pc-windows-msvc` with Strawberry Perl) before pushing a `vX.Y.Z` tag.
4. After tagging and publishing, update `packaging/` templates with `packaging/update-manifests.sh <version> <SHA256SUMS.txt>`.

## Calling `zecli` from Scripts and AI Agents

- Always pass `--json` for machine parsing: `stdout` carries a single JSON envelope (`schema_version`, `ok`, `data` or `error`, optional `meta`); diagnostics go to `stderr`.
- Never pass secrets as literal command-line arguments. Use OS keychain mode on desktop or `--password-file`, `--password-stdin`, or `ZECLI_PASSWORD` on headless hosts. Pass Zebra RPC credentials via `--rpc-cookie-file` or `ZECLI_ZEBRA_RPC_COOKIE_FILE`.
- Always preview value-moving actions with `--dry-run --json` before broadcasting when operating autonomously.
- Exit codes are stable:
  - `0`: success
  - `2`: usage or validation error
  - `3`: authentication or vault decryption error
  - `4`: wallet spending policy or `--max-zec` rejection
  - `5`: network, `lightwalletd`/Zaino/Zebra, or Near Intents quote/API error
  - `6`: wallet advisory file-lock contention

## Repository Engineering Invariants

- `#![forbid(unsafe_code)]` at crate root.
- Never shell out to external binaries over ambient `PATH` for cryptography, secrets, or clipboard operations.
- Keep wallet databases encrypted with bundled SQLCipher at rest; never store UFVKs, seeds, addresses, or memos in plaintext files.
- Keep Near Intents cleanly isolated under `src/swap/` behind `SwapProvider` so core Zcash commands work offline from Near Intents.
- Always use integer zatoshi arithmetic (`u64`) for balances, fees, and policy checks.
- Sanitize every network-sourced error string and memo before terminal output.
