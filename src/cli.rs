use crate::config::{AuthMode, WalletNetwork};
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

    /// Override lightwalletd server URL (https:// required on mainnet/testnet).
    #[arg(long, global = true, env = "ZECLI_LWD")]
    pub lwd: Option<String>,

    /// Route lightwalletd and Near Intents traffic through a SOCKS5h/Tor proxy (e.g. socks5h://127.0.0.1:9050).
    #[arg(long, global = true, env = "ZECLI_PROXY")]
    pub proxy: Option<String>,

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
    /// Outbound cross-chain swaps via Near Intents 1Click (decoupled from core Zcash commands).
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

#[derive(Debug, Args, Clone)]
pub struct NearIntentsCommonArgs {
    /// Override the Near Intents 1Click API base URL (allows local mock testing).
    #[arg(long = "1click-url", env = "ZECLI_NEAR_INTENTS_URL")]
    pub one_click_url: Option<String>,

    /// Optional file containing a Near Intents 1Click JWT bearer token (waives extra platform fee).
    #[arg(long)]
    pub near_intents_jwt_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum SwapCommand {
    /// List supported destination tokens from Near Intents 1Click.
    Tokens {
        /// Optional chain filter (e.g. base, eth, sol, arb).
        #[arg(long)]
        chain: Option<String>,
        /// Optional symbol filter (e.g. USDC).
        #[arg(long)]
        symbol: Option<String>,
        #[command(flatten)]
        api: NearIntentsCommonArgs,
    },
    /// Request a dry-run Near Intents outbound swap quote without broadcasting.
    Quote {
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
        /// Slippage tolerance in basis points (default: 100 = 1%).
        #[arg(long, default_value_t = 100)]
        slippage_bps: u32,
        /// Use an isolated fresh ephemeral transparent address for refundTo instead of unified Orchard.
        #[arg(long)]
        transparent_refund: bool,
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
