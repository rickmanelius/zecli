# zecli

Cross-platform headless Zcash utility CLI for humans, scripts, and AI agents on macOS, Windows, and Linux.

## Petty-Cash Warning (Pre-v1.0.0)

`zecli` pre-v1.0.0 releases are intended strictly for **petty-cash amounts** (automated tests, agentic payment experiments, nightly top-ups, and small transfers).

**Do not hold or transact sums above $100 in `zecli` until v1.0.0.** Keep primary savings in a dedicated personal wallet (such as Zodl) and fund local machine wallets with small petty-cash balances only.

## Overview

- **Standalone Zcash core:** Create, import, sync, inspect, shield, and send Orchard shielded ZEC across multiple isolated named wallets on macOS, Windows, and Linux with zero background daemon.
- **Automation and agent parity:** Every command provides clean human output by default, strict single-document `--json` output on `stdout`, non-interactive flags, and predictable exit codes (`0` ok, `2` usage, `3` auth, `4` policy block, `5` network/quote failure, `6` lock contention).
- **Security and privacy baseline:** Encrypted-at-rest SQLCipher wallet databases (protecting UFVKs, memos, addresses, and history), in-process AEAD vaults (`XChaCha20-Poly1305`), OS credential store plus headless password-file/stdin/env authentication, advisory file locking, TLS-only `lightwalletd` on mainnet/testnet, optional `--proxy socks5h://...` Tor/SOCKS5 routing, and strict server validation.
- **Decoupled outbound Near Intents swaps:** Quote, dry-run, execute, and track shielded ZEC swaps to external assets (such as USDC on Base) in one repeatable command while keeping core Zcash wallet operations independent.

## Quick Example (Nightly Base USDC Top-Up)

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

## License

Licensed under the [MIT License](LICENSE).
