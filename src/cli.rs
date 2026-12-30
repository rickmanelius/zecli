use crate::config::{AuthMode, WalletNetwork};
use crate::send::pczt::PcztSignerViewMode;
use crate::swap::registry::SwapProviderKind;
use crate::sync::backend::BackendMode;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "zecli",
    version,
    about = "Cross-platform headless Zcash utility CLI for humans, scripts, and AI agents (petty-cash use <$100 until v1.0.0)"
)]
pub struct Cli {
    /// Target named wallet (defaults to the configured default wallet).
    #[arg(long, global = true, env = "ZECLI_WALLET")]
    pub wallet: Option<String>,

    /// Emit deterministic single-document JSON to stdout and route diagnostics to stderr.
    #[arg(long, global = true)]
    pub json: bool,

    /// Override lightwalletd/Zaino server URL (https:// required on mainnet/testnet).
    #[arg(long, global = true, env = "ZECLI_LWD")]
    pub lwd: Option<String>,

    /// Additional ordered fallback lightwalletd/Zaino server URLs (repeatable or comma-separated).
    #[arg(
        long = "lwd-fallback",
        global = true,
        env = "ZECLI_LWD_FALLBACKS",
        value_delimiter = ','
    )]
    pub lwd_fallbacks: Vec<String>,

    /// Preferred Zcash backend adapter (auto, zaino, lightwalletd, or zebra JSON-RPC for probing).
    #[arg(long, global = true, value_enum, env = "ZECLI_BACKEND")]
    pub backend: Option<BackendMode>,

    /// Route lightwalletd and Near Intents traffic through a SOCKS5h/Tor proxy (e.g. socks5h://127.0.0.1:9050).
    #[arg(long, global = true, env = "ZECLI_PROXY")]
    pub proxy: Option<String>,

    /// Route lightwalletd and Near Intents traffic through the embedded Arti Tor client (requires `--features embedded-tor`).
    #[arg(long, global = true, env = "ZECLI_TOR", conflicts_with = "proxy")]
    pub tor: bool,

    /// Override the zecli local data directory.
    #[arg(long, global = true, env = "ZECLI_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Read vault passphrase from a file (recommended for headless Linux and cron jobs).
    #[arg(long, global = true)]
    pub password_file: Option<PathBuf>,

    /// Read vault passphrase from standard input (one line).
    #[arg(long, global = true)]
    pub password_stdin: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage isolated named Zcash wallets.
    Wallet {
        #[command(subcommand)]
        command: WalletCommand,
    },
    /// Sync one wallet or all wallets against lightwalletd.
    Sync {
        /// Sync every registered wallet.
        #[arg(long)]
        all: bool,
    },
    /// Display wallet sync height and status.
    Status,
    /// Display spendable, pending, locked, and total balances.
    Balance,
    /// Show, derive, or parse Zcash addresses.
    Address {
        /// Derive a fresh diversified shielded unified address.
        #[arg(long, conflicts_with_all = ["transparent", "parse"])]
        new: bool,
        /// Show the wallet's transparent receiver address.
        #[arg(long, conflicts_with_all = ["new", "parse"])]
        transparent: bool,
        /// Parse any Zcash address and print its receivers without accessing a wallet.
        #[arg(long, conflicts_with_all = ["new", "transparent"])]
        parse: Option<String>,
    },
    /// Send shielded ZEC directly to a unified, shielded, or transparent address.
    Send {
        /// Recipient Zcash address.
        to: String,
        /// Exact ZEC amount to send (e.g. 0.05).
        #[arg(required_unless_present = "max_amount", conflicts_with = "max_amount")]
        amount: Option<String>,
        /// Send all spendable funds minus the ZIP-317 network fee.
        #[arg(long)]
        max_amount: bool,
        /// Optional UTF-8 memo (shielded receivers only).
        #[arg(long)]
        memo: Option<String>,
        /// Preview pool selection, fee, and policy check without signing or broadcasting.
        #[arg(long)]
        dry_run: bool,
    },
    /// Shield confirmed transparent funds into the Orchard shielded pool.
    Shield {
        /// Preview shielding fee and inputs without signing or broadcasting.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print decrypted transaction history.
    History {
        /// Maximum number of recent transactions to return.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Inspect a single transaction by txid.
    Tx {
        /// Hex-encoded Zcash transaction ID.
        txid: String,
    },
    /// Configure optional per-wallet soft spending guardrails.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Configure global or per-wallet settings such as ordered lightwalletd/Zaino endpoints and backend mode.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Probe Zcash backends (Zaino, Zebra JSON-RPC, lightwalletd) and inspect consensus network upgrades.
    Backend {
        #[command(subcommand)]
        command: BackendCommand,
    },
    /// Orchestrate capability-scoped petty-cash child envelopes (create, fund, list, sweep, retire).
    Envelope {
        #[command(subcommand)]
        command: EnvelopeCommand,
    },
    /// Two-phase ZIP-374 PCZT plan-and-sign workflow (create, inspect, prove, sign, combine, broadcast).
    Pczt {
        #[command(subcommand)]
        command: PcztCommand,
    },
    /// Bidirectional cross-chain swaps via Near Intents 1Click (decoupled from core Zcash commands).
    Swap {
        #[command(subcommand)]
        command: SwapCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum WalletCommand {
    /// Create a new wallet with a fresh 24-word recovery phrase.
    Create {
        /// Unique wallet name (ASCII letters, digits, '-' or '_').
        name: String,
        /// Target Zcash network.
        #[arg(long, value_enum, default_value_t = WalletNetwork::Main)]
        network: WalletNetwork,
        /// Credential storage mode (OS keychain on desktop, passphrase vault on headless servers).
        #[arg(long, value_enum, default_value_t = AuthMode::Keychain)]
        auth_mode: AuthMode,
        /// Optional explicit birthday block height (skips querying lightwalletd for tip height when provided).
        #[arg(long)]
        birthday: Option<u32>,
    },
    /// Import an existing 12- or 24-word recovery phrase (read via stdin or hidden TTY prompt).
    Import {
        /// Unique wallet name.
        name: String,
        /// Target Zcash network.
        #[arg(long, value_enum, default_value_t = WalletNetwork::Main)]
        network: WalletNetwork,
        /// Credential storage mode.
        #[arg(long, value_enum, default_value_t = AuthMode::Keychain)]
        auth_mode: AuthMode,
        /// Optional wallet birthday block height to speed up initial scan.
        #[arg(long)]
        birthday: Option<u32>,
        /// Read the recovery phrase from a single line on stdin (non-interactive automation).
        #[arg(long)]
        phrase_stdin: bool,
    },
    /// Import a Unified Full Viewing Key (UFVK) as a watch-only wallet with zero spending authority.
    ImportUfvk {
        /// Unique wallet name.
        name: String,
        /// Target Zcash network.
        #[arg(long, value_enum, default_value_t = WalletNetwork::Main)]
        network: WalletNetwork,
        /// Credential storage mode.
        #[arg(long, value_enum, default_value_t = AuthMode::Keychain)]
        auth_mode: AuthMode,
        /// Optional wallet birthday block height to speed up initial scan.
        #[arg(long)]
        birthday: Option<u32>,
        /// Read the UFVK from a single line on stdin (non-interactive automation).
        #[arg(long, conflicts_with = "ufvk_file")]
        ufvk_stdin: bool,
        /// Read the UFVK from a non-symlinked file (first non-empty line).
        #[arg(long, conflicts_with = "ufvk_stdin")]
        ufvk_file: Option<PathBuf>,
    },
    /// List all registered wallets.
    List,
    /// Set the default wallet.
    Default {
        /// Wallet name to mark as default.
        name: String,
    },
    /// Rename an existing wallet.
    Rename {
        /// Current wallet name.
        from: String,
        /// New wallet name.
        to: String,
    },
    /// Safely delete a wallet (removes database and vault files before removing OS credentials).
    Delete {
        /// Wallet name to delete.
        name: String,
        /// Required confirmation flag for destructive wallet deletion.
        #[arg(long)]
        yes: bool,
    },
    /// Display the recovery phrase and birthday height (uses alternate screen on TTY, never copies to clipboard).
    Recovery {
        /// Required explicit acknowledgement to reveal secret recovery words.
        #[arg(long)]
        reveal: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Show the wallet's active soft spending guardrails.
    Show,
    /// Set or update soft spending guardrails on the wallet.
    Set {
        /// Maximum ZEC allowed in any single send or swap.
        #[arg(long)]
        max_tx_zec: Option<String>,
        /// Maximum rolling 24-hour ZEC spend across all sends and swaps.
        #[arg(long)]
        max_24h_zec: Option<String>,
        /// Optional repeatable allowed destination address (Zcash address or chain:SYMBOL:address).
        #[arg(long = "allow-dest")]
        allow_destinations: Vec<String>,
    },
    /// Remove all soft spending guardrails from the wallet.
    Clear,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Manage ordered lightwalletd/Zaino primary and fallback endpoints (global or per-wallet via --wallet).
    Lwd {
        #[command(subcommand)]
        command: LwdConfigCommand,
    },
    /// Manage preferred Zcash backend adapter mode (global or per-wallet via --wallet).
    Backend {
        #[command(subcommand)]
        command: BackendConfigCommand,
    },
    /// Manage default cross-chain swap provider (near-intents or near-confidential).
    Swap {
        #[command(subcommand)]
        command: SwapConfigCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum SwapConfigCommand {
    /// Show configured default swap provider.
    Show,
    /// Set global default swap provider (`near-intents` or `near-confidential`).
    Set {
        /// Swap provider identifier.
        #[arg(value_enum)]
        provider: SwapProviderKind,
    },
    /// Clear configured swap provider (reverts to `near-intents`).
    Clear,
}

#[derive(Debug, Subcommand)]
pub enum BackendConfigCommand {
    /// Show configured backend mode globally and for any targeted wallet.
    Show,
    /// Set preferred backend mode (pass --wallet <name> for per-wallet scope, or omit for global scope).
    Set {
        /// Backend adapter mode to enforce.
        #[arg(value_enum)]
        mode: BackendMode,
    },
    /// Clear configured backend mode (reverts to `auto` unless overridden at another scope).
    Clear,
}

#[derive(Debug, Subcommand)]
pub enum BackendCommand {
    /// Connect to a Zcash backend endpoint (Zaino, lightwalletd, or Zebra JSON-RPC), verify chain identity and consensus branch, and report capabilities.
    Probe {
        /// Target Zcash network to verify against (defaults to wallet network when --wallet is provided, otherwise main).
        #[arg(long, value_enum)]
        network: Option<WalletNetwork>,
        /// Optional explicit endpoint URL to probe (overrides --lwd / configured endpoints; required for regtest Zebra RPC).
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional file containing `user:password` Basic auth credentials for Zebra JSON-RPC.
        #[arg(long, env = "ZECLI_ZEBRA_RPC_COOKIE_FILE")]
        rpc_cookie_file: Option<PathBuf>,
    },
    /// Display the Zcash network upgrade schedule (Overwinter through NU6.3/Ironwood, NU7, NU8) and ZIP-218 expiry delta from librustzcash.
    Upgrades {
        /// Target Zcash network.
        #[arg(long, value_enum, default_value_t = WalletNetwork::Main)]
        network: WalletNetwork,
        /// Optional block height to inspect active and next scheduled upgrade.
        #[arg(long)]
        height: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
pub enum EnvelopeCommand {
    /// Mint a capability-scoped child petty-cash wallet under a parent wallet, with optional soft policy caps and initial funding.
    Create {
        /// Unique name for the new child envelope wallet.
        name: String,
        /// Parent wallet that sponsors and receives sweeps from this envelope (defaults to --wallet / default wallet).
        #[arg(long)]
        parent: Option<String>,
        /// Credential storage mode for the child wallet (keychain on desktop, vault on headless hosts).
        #[arg(long, value_enum, default_value_t = AuthMode::Keychain)]
        auth_mode: AuthMode,
        /// Optional explicit birthday block height (skips querying lightwalletd when provided).
        #[arg(long)]
        birthday: Option<u32>,
        /// Optional human or task label stored in non-secret wallet discovery metadata.
        #[arg(long)]
        label: Option<String>,
        /// Optional initial shielded ZEC amount to fund from the parent wallet immediately.
        #[arg(long)]
        fund_zec: Option<String>,
        /// Optional maximum ZEC allowed per single send or swap from this child envelope.
        #[arg(long)]
        max_tx_zec: Option<String>,
        /// Optional maximum rolling 24-hour ZEC spend from this child envelope.
        #[arg(long)]
        max_24h_zec: Option<String>,
        /// Optional repeatable allowed destination address for this child envelope.
        #[arg(long = "allow-dest")]
        allow_destinations: Vec<String>,
        /// Optional vault passphrase file for the child wallet (defaults to ZECLI_CHILD_PASSWORD or parent credential input).
        #[arg(long)]
        child_password_file: Option<PathBuf>,
        /// Preview envelope creation, policy, and optional funding transfer without creating files or broadcasting.
        #[arg(long)]
        dry_run: bool,
    },
    /// List registered child petty-cash envelopes (optionally filtered by parent wallet).
    List {
        /// Optional parent wallet filter.
        #[arg(long)]
        parent: Option<String>,
    },
    /// Sweep all spendable funds from a child envelope back to its parent wallet's shielded address.
    Sweep {
        /// Child envelope wallet name to sweep.
        name: String,
        /// Optional vault passphrase file for the child wallet (defaults to ZECLI_CHILD_PASSWORD or parent credential input).
        #[arg(long)]
        child_password_file: Option<PathBuf>,
        /// Preview exact sweep amount, fee, recipient, and expiry height without signing or broadcasting.
        #[arg(long)]
        dry_run: bool,
    },
    /// Retire and delete a child petty-cash envelope (optionally sweeping remaining funds back to the parent first).
    Retire {
        /// Child envelope wallet name to retire.
        name: String,
        /// Required confirmation flag for destructive envelope retirement.
        #[arg(long)]
        yes: bool,
        /// Sweep spendable balance back to the parent wallet before deleting the child envelope.
        #[arg(long)]
        sweep: bool,
        /// Allow deleting a child envelope even if funds remain (discarding local wallet files).
        #[arg(long)]
        force_nonempty: bool,
        /// Optional vault passphrase file for the child wallet (defaults to ZECLI_CHILD_PASSWORD or parent credential input).
        #[arg(long)]
        child_password_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum PcztCommand {
    /// Phase 1 (Planner): Build an unsigned ZIP-374 `.pczt` proposal from any wallet (including watch-only UFVK wallets).
    Create {
        /// Recipient Zcash address.
        to: String,
        /// Exact ZEC amount to send (e.g. 0.05).
        amount: String,
        /// Output file path for the full ZIP-374 `.pczt` binary.
        #[arg(long)]
        out: PathBuf,
        /// Optional UTF-8 memo (shielded receivers only).
        #[arg(long)]
        memo: Option<String>,
        /// Optional explicit expiry height (skips querying lightwalletd when provided).
        #[arg(long)]
        expiry_height: Option<u32>,
        /// Optional path to also write a redacted signer view (`--signer-view full|compact`) for an air-gapped or hardware signer.
        #[arg(long)]
        signer_out: Option<PathBuf>,
        /// Redaction level for `--signer-out` (default: compact).
        #[arg(long, value_enum, default_value_t = PcztSignerViewMode::Compact)]
        signer_view: PcztSignerViewMode,
    },
    /// Phase 2 (Verifier): Parse, validate, and inspect any ZIP-374 `.pczt` file offline without touching wallet keys.
    Inspect {
        /// Input `.pczt` file path.
        file: PathBuf,
    },
    /// Phase 3a (Prover): Attach Halo2 Orchard/Ironwood ZK proofs to a `.pczt` offline without spending keys.
    Prove {
        /// Input `.pczt` file path.
        file: PathBuf,
        /// Output `.pczt` file path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Phase 3b (Isolated Signer): Policy-check and sign a `.pczt` completely offline using the target spending wallet.
    Sign {
        /// Input `.pczt` file path.
        file: PathBuf,
        /// Output signed `.pczt` file path.
        #[arg(long)]
        out: PathBuf,
        /// Also generate Halo2 Orchard/Ironwood proofs in the same offline signing step.
        #[arg(long)]
        prove: bool,
    },
    /// Phase 3c (Combiner): Merge two or more `.pczt` files (for example, planner-proved + air-gapped-signed).
    Combine {
        /// Input `.pczt` file paths (at least two).
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Output combined `.pczt` file path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Phase 4 (Extractor & Broadcaster): Finalize spends, extract the signed transaction, optionally store in `--wallet`, and broadcast.
    Broadcast {
        /// Input fully proved and signed `.pczt` file path.
        file: PathBuf,
        /// Target network when broadcasting without `--wallet` (defaults to wallet network when `--wallet` is provided).
        #[arg(long, value_enum)]
        network: Option<WalletNetwork>,
        /// Validate extraction and compute txid without broadcasting or mutating wallet state.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum LwdConfigCommand {
    /// Show configured lightwalletd endpoints globally and for any targeted wallet.
    Show {
        /// Optional network filter when displaying global endpoints.
        #[arg(long, value_enum)]
        network: Option<WalletNetwork>,
    },
    /// Set an ordered list of lightwalletd endpoints (pass --wallet <name> for per-wallet scope, or --network for global scope).
    Set {
        /// Target Zcash network for global endpoints (ignored when --wallet is passed).
        #[arg(long, value_enum, default_value_t = WalletNetwork::Main)]
        network: WalletNetwork,
        /// Ordered list of lightwalletd URLs (primary first, followed by fallbacks).
        #[arg(required = true)]
        endpoints: Vec<String>,
    },
    /// Clear configured lightwalletd endpoints (pass --wallet <name> for per-wallet scope, or --network for global scope).
    Clear {
        /// Target Zcash network for global endpoints (ignored when --wallet is passed).
        #[arg(long, value_enum, default_value_t = WalletNetwork::Main)]
        network: WalletNetwork,
    },
}

#[derive(Debug, Args, Clone)]
pub struct NearIntentsCommonArgs {
    /// Cross-chain swap provider (defaults to configured default or `near-intents`).
    #[arg(long, value_enum, env = "ZECLI_SWAP_PROVIDER")]
    pub provider: Option<SwapProviderKind>,

    /// Override the active swap provider's API base URL (allows local mock testing).
    #[arg(long)]
    pub provider_url: Option<String>,

    /// Override the Near Intents 1Click API base URL (allows local mock testing).
    #[arg(long = "1click-url", env = "ZECLI_NEAR_INTENTS_URL")]
    pub one_click_url: Option<String>,

    /// Override the Near Intents Confidential Intents private-shard API base URL.
    #[arg(long = "confidential-url", env = "ZECLI_CONFIDENTIAL_INTENTS_URL")]
    pub confidential_url: Option<String>,

    /// Optional file containing a Near Intents 1Click JWT bearer token (waives extra platform fee).
    #[arg(long)]
    pub near_intents_jwt_file: Option<PathBuf>,

    /// File containing a Confidential Intents session token (plain line or JSON `{session_token, session_id}`; rejects symlinks).
    #[arg(long, conflicts_with = "session_token_stdin")]
    pub session_token_file: Option<PathBuf>,

    /// Read a Confidential Intents session token from standard input (one line; never pass secrets as CLI arguments).
    #[arg(long, conflicts_with = "session_token_file")]
    pub session_token_stdin: bool,

    /// Explicitly opt into falling back to public Near Intents 1Click if the Confidential Intents private shard is unavailable (off by default; fail-closed).
    #[arg(long)]
    pub fallback_to_1click: bool,
}

#[derive(Debug, Subcommand)]
pub enum SwapCommand {
    /// List registered cross-chain swap providers, privacy models, and fallback behavior.
    Providers,
    /// Verify authenticated Near Intents Confidential Intents session status and shard readiness.
    SessionStatus {
        #[command(flatten)]
        api: NearIntentsCommonArgs,
    },
    /// List supported tokens from the selected cross-chain swap provider.
    Tokens {
        /// Optional chain filter (e.g. base, eth, sol, btc, arb).
        #[arg(long)]
        chain: Option<String>,
        /// Optional symbol filter (e.g. USDC).
        #[arg(long)]
        symbol: Option<String>,
        #[command(flatten)]
        api: NearIntentsCommonArgs,
    },
    /// Request a dry-run Near Intents swap quote (outbound ZEC -> external via --to-asset, or inbound external -> ZEC via --from-asset).
    Quote {
        /// Outbound destination token identifier (e.g. base:USDC or raw 1Click assetId).
        #[arg(
            long,
            conflicts_with_all = ["from_asset", "refund_to", "amount_in"],
            required_unless_present = "from_asset"
        )]
        to_asset: Option<String>,
        /// Outbound destination recipient address on target chain.
        #[arg(long, conflicts_with = "from_asset")]
        to: Option<String>,
        /// Inbound origin token identifier on an external chain (e.g. base:USDC, eth:ETH, sol:SOL, btc:BTC).
        #[arg(
            long,
            conflicts_with_all = ["to_asset", "to", "amount_out"],
            required_unless_present = "to_asset"
        )]
        from_asset: Option<String>,
        /// External-chain refund address for inbound swaps.
        #[arg(long, conflicts_with = "to_asset")]
        refund_to: Option<String>,
        /// Exact external-chain token amount to send for an inbound swap (EXACT_INPUT).
        #[arg(long, conflicts_with_all = ["amount_zec", "amount_out", "to_asset"])]
        amount_in: Option<String>,
        /// Exact ZEC amount (EXACT_INPUT for outbound swaps, or EXACT_OUTPUT for inbound swaps).
        #[arg(long, conflicts_with_all = ["amount_in", "amount_out"])]
        amount_zec: Option<String>,
        /// Exact destination token amount to receive for an outbound swap (EXACT_OUTPUT, e.g. 10 for 10 USDC).
        #[arg(long, conflicts_with_all = ["amount_in", "amount_zec", "from_asset"])]
        amount_out: Option<String>,
        /// Slippage tolerance in basis points (default: 100 = 1%).
        #[arg(long, default_value_t = 100)]
        slippage_bps: u32,
        /// Use an isolated fresh ephemeral transparent address for outbound refundTo instead of unified Orchard.
        #[arg(long)]
        transparent_refund: bool,
        #[command(flatten)]
        api: NearIntentsCommonArgs,
    },
    /// Acquire shielded ZEC directly from an external chain (Base, Ethereum, Solana, Bitcoin) via Near Intents 1Click.
    Receive {
        /// Origin token identifier on an external chain (e.g. base:USDC, eth:ETH, sol:SOL, btc:BTC).
        #[arg(long)]
        from_asset: String,
        /// External-chain refund address on the origin chain if the swap expires or fails.
        #[arg(long)]
        refund_to: String,
        /// Exact external-chain token amount to deposit (EXACT_INPUT).
        #[arg(
            long,
            conflicts_with = "amount_zec",
            required_unless_present = "amount_zec"
        )]
        amount_in: Option<String>,
        /// Exact shielded ZEC amount to receive (EXACT_OUTPUT).
        #[arg(
            long,
            conflicts_with = "amount_in",
            required_unless_present = "amount_in"
        )]
        amount_zec: Option<String>,
        /// Slippage tolerance in basis points (default: 100 = 1%).
        #[arg(long, default_value_t = 100)]
        slippage_bps: u32,
        /// Minimum remaining quote validity in seconds before returning a live deposit address (default: 180).
        #[arg(long, default_value_t = 180)]
        min_expiry_secs: u64,
        /// Preview inbound quote without generating or persisting a live deposit address.
        #[arg(long)]
        dry_run: bool,
        /// Poll swap status until settled, refunded, or timeout.
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait when --wait is set.
        #[arg(long, default_value_t = 600)]
        wait_timeout_secs: u64,
        #[command(flatten)]
        api: NearIntentsCommonArgs,
    },
    /// Single repeatable command to quote, validate, send shielded ZEC, and track an outbound Near Intents swap.
    Send {
        /// Destination token identifier (e.g. base:USDC or raw 1Click assetId).
        #[arg(long)]
        to_asset: String,
        /// Destination recipient address on target chain.
        #[arg(long)]
        to: String,
        /// Exact ZEC amount to spend (EXACT_INPUT).
        #[arg(
            long,
            conflicts_with = "amount_out",
            required_unless_present = "amount_out"
        )]
        amount_zec: Option<String>,
        /// Exact destination token amount to receive (EXACT_OUTPUT, e.g. 10 for 10 USDC).
        #[arg(
            long,
            conflicts_with = "amount_zec",
            required_unless_present = "amount_zec"
        )]
        amount_out: Option<String>,
        /// Optional maximum ZEC spend ceiling (protects EXACT_OUTPUT swaps from ZEC price drops).
        #[arg(long)]
        max_zec: Option<String>,
        /// Slippage tolerance in basis points (default: 100 = 1%).
        #[arg(long, default_value_t = 100)]
        slippage_bps: u32,
        /// Minimum remaining quote validity in seconds before signing (default: 180).
        #[arg(long, default_value_t = 180)]
        min_expiry_secs: u64,
        /// Preview quote, fees, and policy compliance without signing or broadcasting.
        #[arg(long)]
        dry_run: bool,
        /// Poll swap status until settled, refunded, or timeout.
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait when --wait is set.
        #[arg(long, default_value_t = 600)]
        wait_timeout_secs: u64,
        /// Use an isolated fresh ephemeral transparent address for refundTo instead of unified Orchard.
        #[arg(long)]
        transparent_refund: bool,
        #[command(flatten)]
        api: NearIntentsCommonArgs,
    },
    /// Check settlement status for a Near Intents deposit address.
    Status {
        /// One-time deposit address returned by swap send.
        deposit_address: String,
        #[command(flatten)]
        api: NearIntentsCommonArgs,
    },
}
