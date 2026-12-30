# zecli

Cross-platform headless Zcash utility CLI for humans, scripts, and AI agents on macOS, Windows, and Linux.

## Petty-Cash Warning (Pre-v1.0.0)

`zecli` pre-v1.0.0 releases are intended strictly for **petty-cash amounts** (automated tests, agentic payment experiments, nightly top-ups, and small transfers).

**Do not hold or transact sums above $100 in `zecli` until v1.0.0.** Keep primary savings in a dedicated personal wallet (such as Zodl) and fund local machine wallets with small petty-cash balances only.

## Overview

- **Standalone Zcash core:** Create, import (seed or watch-only UFVK), sync, inspect, shield, and send Orchard/Ironwood shielded ZEC across multiple isolated named wallets on macOS, Windows, and Linux with zero background daemon.
- **Capability-scoped petty-cash envelopes and ZIP-374 PCZT signing:** Mint, fund, policy-cap, sweep, and retire isolated parent/child petty-cash wallets (`zecli envelope`), and separate unsigned transaction planning from offline policy-checked signing and Halo2 proving using ZIP-374 PCZTs (`zecli pczt`).
- **Next-generation Zcash backends (Zebra and Zaino):** Auto-classifies compact-block gRPC servers (`Zaino` or `lightwalletd`) and backing full nodes (`Zebra` or `zcashd`), enforces explicit `--backend zaino` mode when migrating off legacy `zcashd`, includes a direct Zebra JSON-RPC adapter (`--backend zebra`) for verified probing, tree states, tx verification, and broadcast, and tracks Zcash network upgrades (NU6.3/Ironwood, NU7/ZIP-218 120-block expiry, NU8) directly from `librustzcash`.
- **Automation and agent parity:** Every command provides clean human output by default, strict single-document `--json` output on `stdout`, non-interactive flags, and predictable exit codes (`0` ok, `2` usage, `3` auth, `4` policy block, `5` network/quote failure, `6` lock contention).
- **Security and privacy baseline:** Encrypted-at-rest SQLCipher wallet databases (protecting UFVKs, memos, addresses, and history), in-process AEAD vaults (`XChaCha20-Poly1305`), OS credential store plus headless password-file/stdin/env authentication, advisory file locking, owner-only permissions (`0700`/`0600` on Unix and protected owner-only NTFS DACLs on Windows), TLS-only `lightwalletd`/Zaino on mainnet/testnet, explicit ordered fallback endpoints, optional `--proxy socks5h://...` routing, and an optional embedded Arti Tor transport (`--features embedded-tor`).
- **Decoupled pluggable cross-chain swaps (Near Intents 1Click and Confidential Intents):** Select providers with `--provider <near-intents|near-confidential>` (or `zecli config swap set`), list capabilities via `zecli swap providers`, verify private-shard sessions via `zecli swap session-status`, and quote, dry-run, execute, and track both outbound (`swap send`) and inbound (`swap receive`) shielded ZEC swaps while keeping core Zcash wallet operations independent.

## Installation and Bootstrapping

### Prerequisites (For Cargo Install or Source Builds)

- **Rust `>= 1.91`** (Cargo edition 2024). Check with `rustc --version`, or update via `rustup update stable`.
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).
- **Linux (Ubuntu / Debian):** D-Bus development headers for `keyring`:
  ```bash
  sudo apt-get update && sudo apt-get install -y libdbus-1-dev pkg-config
  ```
- **Windows:** Visual Studio C++ Build Tools (MSVC) and **Strawberry Perl** (`C:\Strawberry\perl\bin` ahead of MSYS2 Perl on `PATH`) for vendored OpenSSL/SQLCipher. Build from PowerShell (`pwsh`).

### Option 1: Install from crates.io

```bash
cargo install zecli --locked

# Optional embedded Arti Tor client (--tor flag)
cargo install zecli --locked --features embedded-tor
```

### Option 2: Build and Install from Source

```bash
git clone https://github.com/rickmanelius/zecli.git
cd zecli

# Build release binary (first clean build compiles vendored OpenSSL/SQLCipher and takes ~2 min)
cargo build --release --locked

# Or install directly into ~/.cargo/bin
cargo install --path . --locked

# Optional: include embedded Arti Tor transport (--tor)
cargo install --path . --locked --features embedded-tor

# Verify your local build with the full test suite
cargo test --all-targets
```

### Option 3: Prebuilt Release Binaries

Tagged releases publish prebuilt archives for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `arm64`), and Windows (`x86_64`) along with `SHA256SUMS.txt` and GitHub SLSA build provenance attestations.

Verify an archive before running it:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify zecli-v0.5.0-aarch64-apple-darwin.tar.gz --repo rickmanelius/zecli
```

### Package Manager Templates

Release manifest templates live in this repository under `packaging/` and are updated per release with `packaging/update-manifests.sh <version> <SHA256SUMS.txt>`:

- **Homebrew (macOS and Linux):** `packaging/homebrew/zecli.rb`
- **Scoop (Windows):** `packaging/scoop/zecli.json`
- **Winget (Windows):** `packaging/winget/`

### First-Run Bootstrap Walkthrough (Start on Testnet)

1. **Choose credential storage:**
   - Desktop interactive use: `--auth-mode keychain` (stores wrapping key in macOS Keychain, Windows Credential Manager, or Linux Secret Service).
   - Headless servers, CI, cron, or AI agents: `--auth-mode vault` with a `0600` passphrase file (or `--password-stdin` / `ZECLI_PASSWORD`).
2. **Create a headless passphrase file and an isolated testnet workspace:**

```bash
mkdir -p ~/.config/zecli && chmod 700 ~/.config/zecli
umask 077 && printf '%s\n' 'replace-with-strong-passphrase' > ~/.config/zecli/test.pass

# Optional: isolate state in a custom directory
export ZECLI_DATA_DIR="$HOME/.local/share/zecli-test"

# Create a testnet wallet and check its shielded address
zecli wallet create sandbox --network test --auth-mode vault --password-file ~/.config/zecli/test.pass --json
zecli address --wallet sandbox --json

# Set soft spending guardrails before moving any funds
zecli policy set --wallet sandbox --max-tx-zec 0.25 --max-24h-zec 0.50 --password-file ~/.config/zecli/test.pass --json

# Sync and inspect balance
zecli sync --wallet sandbox --password-file ~/.config/zecli/test.pass --json
zecli balance --wallet sandbox --password-file ~/.config/zecli/test.pass --json

# Always preview sends with --dry-run --json before broadcasting
zecli send u1TEST_RECIPIENT 0.01 --wallet sandbox --dry-run --password-file ~/.config/zecli/test.pass --json
```

## Quick Examples

### Zebra and Zaino Backend Adapters

```bash
# Inspect librustzcash network upgrade schedule (NU6.3/Ironwood, NU7/ZIP-218, NU8) offline
zecli backend upgrades --network main --height 3543405 --json

# Probe a Zaino indexer backed by Zebra and require Zaino identity
zecli --backend zaino backend probe --network main --endpoint https://zaino.example:443 --json

# Enforce Zaino globally (or per-wallet with --wallet <name>)
zecli config backend set zaino
zecli config lwd set --network main https://zaino-primary.example:443 https://zaino-backup.example:443

# Probe a local self-hosted Zebra JSON-RPC node directly (loopback http:// or remote https://)
zecli --backend zebra backend probe --network main --endpoint http://127.0.0.1:8232 --json
```

The JSON `meta` object reports `backend_indexer` (`zaino`, `lightwalletd`, `zebra-rpc`, `unknown-grpc`) and `backend_node` (`zebra`, `zcashd`, `unknown`) alongside `lwd_endpoint`, `lwd_fallback_used`, and `transport`.

### Nightly Base USDC Top-Up (Outbound Swap)

```bash
# 1. Create a petty-cash mainnet wallet (use --auth-mode vault for headless Linux/cron)
zecli wallet create petty-cash --network main --auth-mode vault --password-file ~/.config/zecli/petty.pass

# 2. Get a fresh shielded address and fund ~$50 ZEC from Zodl
zecli address --wallet petty-cash --new

# 3. Preview converting 10 USDC worth of ZEC to Base USDC
zecli swap send --wallet petty-cash --amount-out 10 --to-asset base:USDC --to 0xYOUR_BASE_ADDRESS --max-zec 0.5 --dry-run --json

# 4. Execute from a bash script or cron job
zecli swap send --wallet petty-cash --amount-out 10 --to-asset base:USDC --to 0xYOUR_BASE_ADDRESS --max-zec 0.5 --password-file ~/.config/zecli/petty.pass --json --wait
```

### Pluggable Swap Providers and Confidential Intents Sessions

```bash
# List registered cross-chain swap providers, privacy models, and fallback semantics
zecli swap providers --json

# Set a global default swap provider
zecli config swap set near-confidential

# Verify an authenticated Confidential Intents session (credentials via file, stdin, or ZECLI_CONFIDENTIAL_SESSION_TOKEN)
zecli swap session-status --session-token-file ~/.config/zecli/confidential.session --json

# Execute an outbound confidential swap on Near's private shard (fails closed on missing auth or shard outage)
zecli swap send --provider near-confidential --session-token-file ~/.config/zecli/confidential.session --wallet petty-cash --amount-out 10 --to-asset base:USDC --to 0xYOUR_BASE_ADDRESS --max-zec 0.5 --dry-run --json

# Explicitly opt into public 1Click fallback if the private shard is unavailable
zecli swap send --provider near-confidential --session-token-file ~/.config/zecli/confidential.session --fallback-to-1click --wallet petty-cash --amount-out 10 --to-asset base:USDC --to 0xYOUR_BASE_ADDRESS --max-zec 0.5 --dry-run --json
```

**Confidential privacy and fallback guarantees:**
- Public `near-intents` (`near-intents-1click`) submits standard 1Click quotes visible to public solvers.
- Authenticated `near-confidential` (`near-intents-confidential`) routes token discovery, quotes, deposit notifications, and status checks over authenticated private-shard session endpoints (`executionMode: "CONFIDENTIAL_SHARD"`), keeping credentials strictly out of CLI arguments (non-symlinked file, stdin, or `ZECLI_CONFIDENTIAL_SESSION_TOKEN`).
- Confidential mode fails closed by default: `zecli` refuses to downgrade silently to public 1Click on auth failure (exit code `3`) or private-shard outage (exit code `5`). Pass `--fallback-to-1click` only when availability takes precedence over private-shard execution; the JSON output records the active `provider` and `privacy_model` explicitly.

### Acquire Shielded ZEC from an External Chain (Inbound Swap)

```bash
# Preview acquiring shielded ZEC from Base USDC
zecli swap receive --wallet petty-cash --from-asset base:USDC --amount-in 25 --refund-to 0xYOUR_BASE_ADDRESS --dry-run --json

# Generate a one-time deposit address tied to a fresh diversified shielded address and wait for settlement
zecli swap receive --wallet petty-cash --from-asset base:USDC --amount-in 25 --refund-to 0xYOUR_BASE_ADDRESS --json --wait
```

### Capability-Scoped Petty-Cash Envelopes (Parent / Child Wallets)

```bash
# Mint an isolated child envelope under `treasury`, attach soft spending caps, and fund it
zecli envelope create agent-nightly --parent treasury --auth-mode vault --fund-zec 0.20 --max-tx-zec 0.05 --max-24h-zec 0.15 --label "nightly inference" --password-file ~/.config/zecli/treasury.pass --json

# List active child envelopes
zecli envelope list --parent treasury --json

# Preview sweeping remaining spendable funds back to the parent wallet
zecli envelope sweep agent-nightly --dry-run --password-file ~/.config/zecli/treasury.pass --json

# Sweep funds back to the parent and retire the child envelope in one command
zecli envelope retire agent-nightly --sweep --yes --password-file ~/.config/zecli/treasury.pass --json
```

### Two-Phase ZIP-374 PCZT Plan-and-Sign Workflow

```bash
# Phase 1 (Watch-only planner): build an unsigned ZIP-374 PCZT and compact signer view
zecli --wallet auditor pczt create u1RECIPIENT 0.05 --out tx.pczt --signer-out signer.pczt --signer-view compact --json

# Phase 2 (Any machine, offline): inspect outputs, branch, expiry, and BLAKE2b fingerprint
zecli pczt inspect signer.pczt --json

# Phase 3a (Planner, zero spending keys): generate Halo2 proofs offline in parallel
zecli pczt prove tx.pczt --out proved.pczt --json

# Phase 3b (Isolated signer, offline): enforce soft spending policy and sign with spending key
zecli --wallet hot-signer pczt sign signer.pczt --out signed.pczt --password-file ~/.config/zecli/signer.pass --json

# Phase 3c + Phase 4: combine proved + signed PCZTs, dry-run extract, and broadcast
zecli pczt combine proved.pczt signed.pczt --out final.pczt --json
zecli pczt broadcast final.pczt --dry-run --json
zecli --wallet auditor pczt broadcast final.pczt --json
```

### Watch-Only (UFVK) Wallet Accounts

```bash
# Import a Unified Full Viewing Key with zero spending authority
zecli wallet import-ufvk auditor --network main --auth-mode vault --ufvk-file /path/to/ufvk.txt --password-file ~/.config/zecli/auditor.pass

# Monitor sync, balances, diversified addresses, history, tx details, and inbound swaps
zecli sync --wallet auditor --json
zecli balance --wallet auditor --json
```

Value-moving commands (`send`, `shield`, `swap send`) and `wallet recovery` fail closed with exit code `2` on watch-only wallets.

### Ordered `lightwalletd` / Zaino Fallback Endpoints

```bash
# Configure an explicit ordered list globally for mainnet or per-wallet via --wallet
zecli config lwd set --network main https://zec.rocks:443 https://na.zec.rocks:443
zecli config lwd set --wallet petty-cash https://zec.rocks:443 https://eu.zec.rocks:443

# Or pass fallback endpoints per invocation
zecli sync --wallet petty-cash --lwd https://zec.rocks:443 --lwd-fallback https://na.zec.rocks:443 --json
```

Every primary and fallback server must pass full identity checks (`chain_name`, `sapling_activation_height`, `consensus_branch_id`) and monotonic tip verification before `zecli` accepts it. The JSON envelope reports the active endpoint in `meta.lwd_endpoint` and `meta.lwd_fallback_used`.

### Tor Routing (`--proxy` or Embedded Arti `--tor`)

```bash
# Route via an external Tor daemon (default binary)
zecli --proxy socks5h://127.0.0.1:9050 sync --wallet petty-cash

# Route lightwalletd/Zaino gRPC, Zebra JSON-RPC, and Near Intents HTTP through one embedded Arti Tor circuit manager
cargo build --release --features embedded-tor
zecli --tor sync --wallet petty-cash --json
```

## Filesystem Security and Backup Exclusion Guidance

`zecli` stores encrypted SQLCipher databases (`wallet.db`, `wallet.db-wal`, `wallet.db-shm`), AEAD vault files (`wallet.vault`), and lock files under its data directory (`--data-dir` / `ZECLI_DATA_DIR`, or the platform local data directory).

- **macOS:** `zecli` automatically applies `0700` / `0600` POSIX permissions and sets the `com.apple.metadata:com_apple_backup_excludeItem` extended attribute so Time Machine skips wallet directories. Exclude `~/Library/Application Support/zecli` from third-party cloud sync tools (iCloud Drive, Dropbox, Backblaze).
- **Windows:** `zecli` automatically applies a protected owner-only NTFS DACL (`D:P` blocking inheritance, granting `FILE_ALL_ACCESS` only to the owner SID) to wallet directories, vault files, lock files, and SQLCipher database and `-wal`/`-shm` sidecars. Keep `%LOCALAPPDATA%\zecli` outside OneDrive-synced folders, enable BitLocker full-disk encryption, and exclude `%LOCALAPPDATA%\zecli` from Windows File History or third-party cloud backup agents.
- **Linux:** `zecli` automatically applies `0700` / `0600` POSIX permissions and rejects symlinks. Exclude `~/.local/share/zecli` (or your custom `--data-dir`) explicitly in your backup tool configuration:
  - **restic:** `--exclude "$HOME/.local/share/zecli"`
  - **Borg:** `--exclude "$HOME/.local/share/zecli"`
  - **rsync:** `--exclude '.local/share/zecli/'`

Back up only your offline 24-word recovery phrase and birthday height, never the live encrypted wallet directory.

## License

Licensed under the [MIT License](LICENSE).
