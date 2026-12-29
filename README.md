# zecli

Cross-platform headless Zcash utility CLI for humans, scripts, and AI agents on macOS, Windows, and Linux.

## Petty-Cash Warning (Pre-v1.0.0)

`zecli` pre-v1.0.0 releases are intended strictly for **petty-cash amounts** (automated tests, agentic payment experiments, nightly top-ups, and small transfers).

**Do not hold or transact sums above $100 in `zecli` until v1.0.0.** Keep primary savings in a dedicated personal wallet (such as Zodl) and fund local machine wallets with small petty-cash balances only.

## Overview

- **Standalone Zcash core:** Create, import (seed or watch-only UFVK), sync, inspect, shield, and send Orchard shielded ZEC across multiple isolated named wallets on macOS, Windows, and Linux with zero background daemon.
- **Automation and agent parity:** Every command provides clean human output by default, strict single-document `--json` output on `stdout`, non-interactive flags, and predictable exit codes (`0` ok, `2` usage, `3` auth, `4` policy block, `5` network/quote failure, `6` lock contention).
- **Security and privacy baseline:** Encrypted-at-rest SQLCipher wallet databases (protecting UFVKs, memos, addresses, and history), in-process AEAD vaults (`XChaCha20-Poly1305`), OS credential store plus headless password-file/stdin/env authentication, advisory file locking, owner-only permissions (`0700`/`0600` on Unix and protected owner-only NTFS DACLs on Windows), TLS-only `lightwalletd` on mainnet/testnet, explicit ordered fallback `lightwalletd` endpoints, optional `--proxy socks5h://...` routing, and an optional embedded Arti Tor transport (`--features embedded-tor`).
- **Decoupled bidirectional Near Intents swaps:** Quote, dry-run, execute, and track both outbound (`swap send`) and inbound (`swap receive`) shielded ZEC swaps with external chains (Base, Ethereum, Solana, Bitcoin) while keeping core Zcash wallet operations independent.

## Installation

### From crates.io

```bash
cargo install zecli --locked

# Optional embedded Arti Tor client (--tor flag)
cargo install zecli --locked --features embedded-tor
```

### Prebuilt Release Binaries

Tagged releases publish prebuilt archives for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `arm64`), and Windows (`x86_64`) along with `SHA256SUMS.txt` and GitHub SLSA build provenance attestations.

Verify an archive before running it:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify zecli-v0.2.0-aarch64-apple-darwin.tar.gz --repo rickmanelius/zecli
```

### Package Managers

- **Homebrew (macOS and Linux):** Formula template lives at `packaging/homebrew/zecli.rb`.
- **Scoop (Windows):** Manifest template lives at `packaging/scoop/zecli.json`.
- **Winget (Windows):** Manifests live under `packaging/winget/`.

## Quick Examples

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

### Acquire Shielded ZEC from an External Chain (Inbound Swap)

```bash
# Preview acquiring shielded ZEC from Base USDC
zecli swap receive --wallet petty-cash --from-asset base:USDC --amount-in 25 --refund-to 0xYOUR_BASE_ADDRESS --dry-run --json

# Generate a one-time deposit address tied to a fresh diversified shielded address and wait for settlement
zecli swap receive --wallet petty-cash --from-asset base:USDC --amount-in 25 --refund-to 0xYOUR_BASE_ADDRESS --json --wait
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

### Ordered `lightwalletd` Fallback Endpoints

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

# Route both lightwalletd gRPC and Near Intents HTTP through one embedded Arti Tor circuit manager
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
