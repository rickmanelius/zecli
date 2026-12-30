#![forbid(unsafe_code)]

pub mod cli;
pub mod config;
pub mod error;
pub mod fs_security;
pub mod output;
pub mod policy;
pub mod sanitize;
pub mod secret;
pub mod send;
pub mod storage;
pub mod swap;
pub mod sync;
pub mod wallet;

use crate::cli::{
    BackendCommand, BackendConfigCommand, Cli, Command, ConfigCommand, EnvelopeCommand,
    LwdConfigCommand, NearIntentsCommonArgs, PcztCommand, PolicyCommand, SwapCommand,
    SwapConfigCommand, WalletCommand,
};
use crate::config::{
    GlobalConfig, WalletNetwork, resolve_backend_mode, resolve_data_dir, resolve_lwd_endpoints,
    validate_lwd_endpoint_list,
};
use crate::error::{ExitCode, Result, ZecliError};
use crate::output::{
    JsonMeta, format_zatoshis, parse_zec_to_zatoshis, render_json_error, render_json_success,
    render_json_success_with_meta,
};
use crate::policy::ledger::record_spend;
use crate::policy::rules::{WalletPolicy, clear_policy, load_policy, save_policy};
use crate::secret::headless::CredentialInputs;
use crate::secret::keychain::OsKeyringStore;
use crate::send::broadcast::{
    broadcast_and_record_spend, broadcast_raw_tx, build_and_sign_orchard_transaction,
    build_and_sign_shielding_transactions,
};
use crate::send::builder::{
    SendAmount, SendPlanInput, ZIP317_MIN_FEE_ZATOSHIS, build_send_preview,
    validate_recipient_and_memo,
};
use crate::send::pczt::{
    LocalVaultPcztSigner, PcztBroadcastResult, PcztCreateResult, PcztSignResult, PcztSigner,
    combine_pczts, create_orchard_pczt, enforce_signer_policy, extract_and_store_pczt_transaction,
    extract_pczt_transaction, inspect_pczt, prove_pczt, read_pczt_file, redact_for_external_signer,
    write_pczt_file,
};
use crate::storage::db::open_encrypted_connection;
use crate::storage::index::WalletIndex;
use crate::storage::lock::LockKind;
use crate::swap::SwapProvider;
use crate::swap::confidential::{
    ConfidentialIntentsClient, ENV_CONFIDENTIAL_SESSION_TOKEN,
    resolve_confidential_session_credentials,
};
use crate::swap::executor::{
    InboundSwapInput, InboundSwapResult, OutboundSwapInput, OutboundSwapResult,
    execute_inbound_swap, execute_outbound_swap,
};
use crate::swap::registry::{
    SwapProviderBuildOptions, SwapProviderKind, build_swap_provider, list_swap_providers,
    resolve_swap_provider_kind,
};
use crate::sync::backend::{BackendMode, network_upgrade_info, network_upgrade_schedule};
use crate::sync::lwd::{ConnectedLwdMeta, LwdClient, connect_verified_backend_with_fallback};
use crate::sync::scanner::{compute_bounded_expiry_height_for_network, validate_wire_height};
use crate::sync::tor::NetworkTransport;
use crate::sync::zebra::ZebraRpcClient;
use crate::sync::{read_wallet_balance, read_wallet_status, sync_wallet_from_backend_endpoints};
use crate::wallet::address::{
    WalletAddressOutput, derive_ephemeral_transparent_address, derive_new_shielded_address,
    get_default_shielded_address, get_transparent_address, parse_address,
};
use crate::wallet::envelope::{
    EnvelopeCreateResult, EnvelopeSweepResult, create_scoped_envelope_wallet,
    has_sweepable_balance, list_envelopes, plan_envelope_sweep, resolve_child_credential_inputs,
    retire_envelope_wallet,
};
use crate::wallet::history::{get_transaction, list_transactions};
use crate::wallet::lifecycle::{
    create_wallet_with_options, delete_wallet, import_ufvk_wallet_with_options,
    import_wallet_with_options, open_wallet, read_recovery_details, rename_wallet,
};
use crate::wallet::recovery::{
    display_recovery_alternate_screen, read_mnemonic_from_reader, read_ufvk_from_file,
    read_ufvk_from_reader,
};
use clap::Parser;
use serde::Serialize;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::Path;
use std::time::Duration;
use zcash_client_backend::data_api::WalletRead;

/// Run zecli from an argument vector and return a deterministic exit code.
pub async fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json_requested = raw_args.iter().any(|a| a == "--json");

    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    return ExitCode::Success;
                }
                _ => {
                    let ze = ZecliError::Usage(err.to_string().trim().to_string());
                    emit_error(&ze, json_requested);
                    return ze.exit_code();
                }
            }
        }
    };

    match dispatch(cli).await {
        Ok(()) => ExitCode::Success,
        Err(err) => {
            emit_error(&err, json_requested);
            err.exit_code()
        }
    }
}

fn emit_output<T: Serialize>(json: bool, payload: &T, human: &str) {
    emit_output_with_meta(json, payload, None, human);
}

fn emit_output_with_meta<T: Serialize>(
    json: bool,
    payload: &T,
    meta: Option<JsonMeta>,
    human: &str,
) {
    if json {
        println!("{}", render_json_success_with_meta(payload, meta));
    } else {
        println!("{human}");
    }
}

fn meta_from_lwd(lwd: &ConnectedLwdMeta) -> JsonMeta {
    JsonMeta {
        lwd_endpoint: Some(lwd.endpoint.clone()),
        lwd_fallback_used: Some(lwd.fallback_used),
        transport: Some(lwd.transport.to_string()),
        backend_indexer: Some(lwd.descriptor.indexer.as_str().to_string()),
        backend_node: Some(lwd.descriptor.full_node.as_str().to_string()),
    }
}

fn meta_from_transport(transport: &NetworkTransport) -> Option<JsonMeta> {
    match transport {
        NetworkTransport::Direct => None,
        _ => Some(JsonMeta {
            lwd_endpoint: None,
            lwd_fallback_used: None,
            transport: Some(transport.label().to_string()),
            backend_indexer: None,
            backend_node: None,
        }),
    }
}

fn resolve_effective_backend(
    data_dir: &Path,
    cli_backend: Option<BackendMode>,
    wallet_backend: Option<BackendMode>,
) -> Result<BackendMode> {
    let global_cfg = GlobalConfig::load(data_dir)?;
    Ok(resolve_backend_mode(
        cli_backend,
        wallet_backend,
        global_cfg.backend_mode(),
    ))
}

fn resolve_swap_provider_for_cli(
    data_dir: &Path,
    api: &NearIntentsCommonArgs,
    transport: &NetworkTransport,
    password_stdin: bool,
) -> Result<Box<dyn SwapProvider>> {
    if api.session_token_stdin && password_stdin {
        return Err(ZecliError::Usage(
            "cannot combine --session-token-stdin with --password-stdin; pass one secret via file or environment variable".into(),
        ));
    }
    let global_cfg = GlobalConfig::load(data_dir)?;
    let provider = resolve_swap_provider_kind(api.provider, global_cfg.swap_provider());
    let opts = SwapProviderBuildOptions {
        provider,
        provider_url: api.provider_url.clone(),
        one_click_url: api.one_click_url.clone(),
        confidential_url: api.confidential_url.clone(),
        near_intents_jwt_file: api.near_intents_jwt_file.clone(),
        session_token_file: api.session_token_file.clone(),
        session_token_stdin: api.session_token_stdin,
        fallback_to_1click: api.fallback_to_1click,
    };
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    build_swap_provider(&opts, transport, Some(&mut locked))
}

fn emit_error(err: &ZecliError, json: bool) {
    if json {
        println!("{}", render_json_error(err));
    } else {
        eprintln!(
            "error [{}]: {}",
            err.error_code(),
            sanitize::sanitize_untrusted_text(&err.to_string())
        );
    }
}

fn resolve_endpoints_for_network(
    data_dir: &Path,
    cli_lwd: Option<&str>,
    cli_fallbacks: &[String],
    wallet_endpoints: &[String],
    network: config::WalletNetwork,
) -> Result<Vec<String>> {
    let global_cfg = GlobalConfig::load(data_dir)?;
    let global_endpoints = global_cfg.endpoints_for(network);
    resolve_lwd_endpoints(
        cli_lwd,
        cli_fallbacks,
        wallet_endpoints,
        &global_endpoints,
        network,
    )
}

async fn dispatch(cli: Cli) -> Result<()> {
    let json = cli.json;
    let data_dir = resolve_data_dir(cli.data_dir.as_ref())?;
    if cli.tor && !NetworkTransport::embedded_tor_compiled() {
        return Err(ZecliError::Usage(
            "embedded Tor (--tor) requires building zecli with `--features embedded-tor` (or use `--proxy socks5h://127.0.0.1:9050` with an external Tor daemon)".into(),
        ));
    }
    let cred_store = OsKeyringStore;
    let cred_inputs = CredentialInputs::from_cli(cli.password_file, cli.password_stdin);

    match cli.command {
        Command::Wallet { command } => match command {
            WalletCommand::Create {
                name,
                network,
                auth_mode,
                birthday,
            } => {
                // Fetch live chain tip & TreeState from verified lightwalletd when creating a new
                // mainnet/testnet wallet without an explicit --birthday, so first sync scans only new blocks.
                let (resolved_birthday, treestate, lwd_meta) = match birthday {
                    Some(h) => (Some(h), None, None),
                    None if network != config::WalletNetwork::Regtest => {
                        let transport =
                            NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir)
                                .await?;
                        let endpoints = resolve_endpoints_for_network(
                            &data_dir,
                            cli.lwd.as_deref(),
                            &cli.lwd_fallbacks,
                            &[],
                            network,
                        )?;
                        let backend_mode = resolve_effective_backend(&data_dir, cli.backend, None)?;
                        let (mut client, _, meta) = connect_verified_backend_with_fallback(
                            &endpoints,
                            network,
                            0,
                            &transport,
                            backend_mode,
                        )
                        .await?;
                        let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                        let bday = tip.saturating_sub(10).max(1);
                        let ts = client
                            .get_tree_state(u64::from(bday.saturating_sub(1)))
                            .await?;
                        (Some(bday), Some(ts), Some(meta_from_lwd(&meta)))
                    }
                    None => (None, None, None),
                };
                let summary = create_wallet_with_options(
                    &data_dir,
                    &name,
                    network,
                    auth_mode,
                    resolved_birthday,
                    treestate,
                    cli.lwd,
                    cli.lwd_fallbacks,
                    &cred_store,
                    &cred_inputs,
                )?;
                if json {
                    println!("{}", render_json_success_with_meta(&summary, lwd_meta));
                } else {
                    println!(
                        "Created wallet '{}' ({}, auth: {}, birthday: {})\nDefault shielded address: {}",
                        summary.name,
                        summary.network.as_str(),
                        summary.auth_mode.as_str(),
                        summary.birthday_height,
                        summary.default_address
                    );
                    if let Some(ref phrase) = summary.recovery_phrase {
                        if std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
                            let details = wallet::recovery::RecoveryDetails {
                                wallet: summary.name.clone(),
                                birthday_height: summary.birthday_height,
                                phrase: phrase.clone(),
                            };
                            let stdout = std::io::stdout();
                            let stdin = std::io::stdin();
                            let mut out = stdout.lock();
                            let mut inp = stdin.lock();
                            display_recovery_alternate_screen(&details, &mut out, &mut inp)?;
                        } else {
                            println!(
                                "Save recovery phrase offline (never share or store in plaintext):\n{phrase}"
                            );
                        }
                    }
                }
            }
            WalletCommand::Import {
                name,
                network,
                auth_mode,
                birthday,
                phrase_stdin,
            } => {
                let phrase = if phrase_stdin {
                    let stdin = std::io::stdin();
                    let mut locked = stdin.lock();
                    read_mnemonic_from_reader(&mut locked)?
                } else if std::io::stdin().is_terminal() {
                    let pw = rpassword::prompt_password("Recovery phrase (12 or 24 words): ")
                        .map_err(|e| {
                            ZecliError::Usage(format!("failed to read recovery phrase: {e}"))
                        })?;
                    zeroize::Zeroizing::new(pw)
                } else {
                    return Err(ZecliError::Usage(
                        "non-interactive import requires --phrase-stdin".into(),
                    ));
                };
                let (treestate, lwd_meta) = if let Some(bday) = birthday
                    && network != config::WalletNetwork::Regtest
                {
                    if let Ok(transport) =
                        NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await
                        && let Ok(endpoints) = resolve_endpoints_for_network(
                            &data_dir,
                            cli.lwd.as_deref(),
                            &cli.lwd_fallbacks,
                            &[],
                            network,
                        )
                        && let Ok(backend_mode) =
                            resolve_effective_backend(&data_dir, cli.backend, None)
                        && let Ok((mut client, _, meta)) = connect_verified_backend_with_fallback(
                            &endpoints,
                            network,
                            0,
                            &transport,
                            backend_mode,
                        )
                        .await
                    {
                        let ts = client
                            .get_tree_state(u64::from(bday.saturating_sub(1)))
                            .await
                            .ok();
                        (ts, Some(meta_from_lwd(&meta)))
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
                let summary = import_wallet_with_options(
                    &data_dir,
                    &name,
                    &phrase,
                    network,
                    auth_mode,
                    birthday,
                    treestate,
                    cli.lwd,
                    cli.lwd_fallbacks,
                    &cred_store,
                    &cred_inputs,
                )?;
                let human = format!(
                    "Imported wallet '{}' ({}, birthday: {})\nDefault shielded address: {}",
                    summary.name,
                    summary.network.as_str(),
                    summary.birthday_height,
                    summary.default_address
                );
                emit_output_with_meta(json, &summary, lwd_meta, &human);
            }
            WalletCommand::ImportUfvk {
                name,
                network,
                auth_mode,
                birthday,
                ufvk_stdin,
                ufvk_file,
            } => {
                let ufvk = if let Some(ref path) = ufvk_file {
                    read_ufvk_from_file(path)?
                } else if ufvk_stdin {
                    let stdin = std::io::stdin();
                    let mut locked = stdin.lock();
                    read_ufvk_from_reader(&mut locked)?
                } else if std::io::stdin().is_terminal() {
                    let key =
                        rpassword::prompt_password("Unified Full Viewing Key (uview...): ")
                            .map_err(|e| ZecliError::Usage(format!("failed to read UFVK: {e}")))?;
                    zeroize::Zeroizing::new(key)
                } else {
                    return Err(ZecliError::Usage(
                        "non-interactive UFVK import requires --ufvk-stdin or --ufvk-file".into(),
                    ));
                };
                let (treestate, lwd_meta) = if let Some(bday) = birthday
                    && network != config::WalletNetwork::Regtest
                {
                    if let Ok(transport) =
                        NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await
                        && let Ok(endpoints) = resolve_endpoints_for_network(
                            &data_dir,
                            cli.lwd.as_deref(),
                            &cli.lwd_fallbacks,
                            &[],
                            network,
                        )
                        && let Ok(backend_mode) =
                            resolve_effective_backend(&data_dir, cli.backend, None)
                        && let Ok((mut client, _, meta)) = connect_verified_backend_with_fallback(
                            &endpoints,
                            network,
                            0,
                            &transport,
                            backend_mode,
                        )
                        .await
                    {
                        let ts = client
                            .get_tree_state(u64::from(bday.saturating_sub(1)))
                            .await
                            .ok();
                        (ts, Some(meta_from_lwd(&meta)))
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
                let summary = import_ufvk_wallet_with_options(
                    &data_dir,
                    &name,
                    &ufvk,
                    network,
                    auth_mode,
                    birthday,
                    treestate,
                    cli.lwd,
                    cli.lwd_fallbacks,
                    &cred_store,
                    &cred_inputs,
                )?;
                let human = format!(
                    "Imported watch-only wallet '{}' ({}, birthday: {})\nDefault shielded address: {}",
                    summary.name,
                    summary.network.as_str(),
                    summary.birthday_height,
                    summary.default_address
                );
                emit_output_with_meta(json, &summary, lwd_meta, &human);
            }
            WalletCommand::List => {
                let idx = WalletIndex::load(&data_dir)?;
                let human = if idx.wallets.is_empty() {
                    "No wallets registered.".to_string()
                } else {
                    idx.wallets
                        .iter()
                        .map(|w| {
                            let mark = if w.is_default { "*" } else { " " };
                            let role = if w.watch_only { ", watch-only" } else { "" };
                            format!(
                                "{mark} {} ({}, auth: {}{role})",
                                w.name,
                                w.network.as_str(),
                                w.auth_mode.as_str()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                emit_output(json, &idx.wallets, &human);
            }
            WalletCommand::Default { name } => {
                WalletIndex::with_exclusive_lock(&data_dir, |idx| idx.set_default(&name))?;
                emit_output(
                    json,
                    &serde_json::json!({ "default_wallet": name }),
                    &format!("Default wallet set to '{name}'."),
                );
            }
            WalletCommand::Rename { from, to } => {
                rename_wallet(&data_dir, &from, &to, &cred_store, &cred_inputs)?;
                emit_output(
                    json,
                    &serde_json::json!({ "from": from, "to": to }),
                    &format!("Renamed wallet '{from}' to '{to}'."),
                );
            }
            WalletCommand::Delete { name, yes } => {
                if !yes {
                    return Err(ZecliError::Usage(format!(
                        "refusing to delete wallet '{name}' without --yes confirmation"
                    )));
                }
                delete_wallet(&data_dir, &name, &cred_store)?;
                emit_output(
                    json,
                    &serde_json::json!({ "deleted": name }),
                    &format!("Deleted wallet '{name}'."),
                );
            }
            WalletCommand::Recovery { reveal } => {
                if !reveal {
                    return Err(ZecliError::Usage(
                        "pass --reveal to display sensitive recovery words".into(),
                    ));
                }
                let details = read_recovery_details(
                    &data_dir,
                    cli.wallet.as_deref(),
                    &cred_store,
                    &cred_inputs,
                )?;
                if json {
                    println!("{}", render_json_success(&details));
                } else if std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
                    let stdout = std::io::stdout();
                    let stdin = std::io::stdin();
                    let mut out = stdout.lock();
                    let mut inp = stdin.lock();
                    display_recovery_alternate_screen(&details, &mut out, &mut inp)?;
                } else {
                    println!(
                        "Wallet: {}\nBirthday: {}\nPhrase: {}",
                        details.wallet, details.birthday_height, details.phrase
                    );
                }
            }
        },
        Command::Sync { all } => {
            let idx = WalletIndex::load(&data_dir)?;
            let targets: Vec<String> = if all {
                idx.wallets.iter().map(|w| w.name.clone()).collect()
            } else {
                vec![idx.resolve(cli.wallet.as_deref())?.name.clone()]
            };
            let transport =
                NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
            let mut results = Vec::new();
            let mut last_meta: Option<JsonMeta> = None;
            for name in targets {
                let mut opened = open_wallet(
                    &data_dir,
                    Some(&name),
                    LockKind::Exclusive,
                    &cred_store,
                    &cred_inputs,
                )?;
                let wallet_eps = opened.entry.configured_lwd_endpoints();
                let endpoints = resolve_endpoints_for_network(
                    &data_dir,
                    cli.lwd.as_deref(),
                    &cli.lwd_fallbacks,
                    &wallet_eps,
                    opened.entry.network,
                )?;
                let backend_mode =
                    resolve_effective_backend(&data_dir, cli.backend, opened.entry.backend)?;
                let (st, meta) = sync_wallet_from_backend_endpoints(
                    &opened.entry.name,
                    opened.entry.network,
                    opened.secrets.birthday_height(),
                    &endpoints,
                    &transport,
                    backend_mode,
                    &mut opened.db,
                )
                .await?;
                last_meta = Some(meta_from_lwd(&meta));
                results.push(st);
            }
            let human = results
                .iter()
                .map(|r| {
                    format!(
                        "Synced '{}' ({}): height {:?} via {}",
                        r.wallet,
                        r.network.as_str(),
                        r.synced_height,
                        r.lwd_endpoint.as_deref().unwrap_or("unknown")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit_output_with_meta(json, &results, last_meta, &human);
        }
        Command::Status => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let status = read_wallet_status(
                &opened.entry.name,
                opened.entry.network,
                opened.secrets.birthday_height(),
                &opened.db,
            )?;
            let role = if opened.is_watch_only() {
                " [watch-only]"
            } else {
                ""
            };
            let human = format!(
                "Wallet: {} ({}){role}\nBirthday: {}\nSynced height: {:?}\nChain tip: {:?}",
                status.wallet,
                status.network.as_str(),
                status.birthday_height,
                status.synced_height,
                status.chain_tip_height
            );
            emit_output(json, &status, &human);
        }
        Command::Balance => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
            let role = if opened.is_watch_only() {
                " [watch-only]"
            } else {
                ""
            };
            let human = format!(
                "Wallet: {} ({}){role}\nSpendable:   {} {}\nPending:     {} {}\nTransparent: {} {}\nTotal:       {} {}",
                bal.wallet,
                bal.network.as_str(),
                bal.spendable,
                bal.unit,
                bal.pending,
                bal.unit,
                bal.transparent,
                bal.unit,
                bal.total,
                bal.unit
            );
            emit_output(json, &bal, &human);
        }
        Command::Address {
            new,
            transparent,
            parse,
        } => {
            if let Some(raw) = parse {
                let parsed = parse_address(&raw)?;
                let human = format!(
                    "Address: {}\nNetwork: {}\nKind: {}\nReceivers: {}\nSupports memo: {}",
                    parsed.raw,
                    parsed.network,
                    parsed.kind,
                    parsed.receivers.join(", "),
                    parsed.supports_memo
                );
                emit_output(json, &parsed, &human);
            } else {
                let lock_kind = if new {
                    LockKind::Exclusive
                } else {
                    LockKind::Shared
                };
                let mut opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    lock_kind,
                    &cred_store,
                    &cred_inputs,
                )?;
                let (kind, addr) = if transparent {
                    ("transparent", get_transparent_address(&opened.db)?)
                } else if new {
                    (
                        "shielded_diversified",
                        derive_new_shielded_address(&mut opened.db)?,
                    )
                } else {
                    (
                        "shielded_default",
                        get_default_shielded_address(&opened.db)?,
                    )
                };
                let out = WalletAddressOutput {
                    wallet: opened.entry.name,
                    network: opened.entry.network,
                    kind: kind.to_string(),
                    address: addr.clone(),
                };
                emit_output(json, &out, &addr);
            }
        }
        Command::Send {
            to,
            amount,
            max_amount,
            memo,
            dry_run,
        } => {
            let mut opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Exclusive,
                &cred_store,
                &cred_inputs,
            )?;
            opened.ensure_spending_capable("send funds")?;
            let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
            let transport =
                NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
            let wallet_eps = opened.entry.configured_lwd_endpoints();
            let endpoints = resolve_endpoints_for_network(
                &data_dir,
                cli.lwd.as_deref(),
                &cli.lwd_fallbacks,
                &wallet_eps,
                opened.entry.network,
            )?;
            let local_tip = opened
                .db
                .chain_height()
                .map_err(|e| {
                    ZecliError::Storage(format!("failed to read local chain height: {e}"))
                })?
                .map(u32::from)
                .unwrap_or(0);
            let backend_mode =
                resolve_effective_backend(&data_dir, cli.backend, opened.entry.backend)?;
            let (mut client, _info, lwd_meta) = connect_verified_backend_with_fallback(
                &endpoints,
                opened.entry.network,
                local_tip,
                &transport,
                backend_mode,
            )
            .await?;
            let tip = validate_wire_height(client.get_latest_block().await?.height)?;

            let send_amount = if max_amount {
                SendAmount::MaxAmount
            } else {
                let raw = amount.ok_or_else(|| {
                    ZecliError::Usage("provide an exact ZEC amount or pass --max-amount".into())
                })?;
                SendAmount::Exact(parse_zec_to_zatoshis(&raw)?)
            };

            let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
            let plan_in = SendPlanInput {
                wallet_name: opened.entry.name.clone(),
                network: opened.entry.network,
                recipient: to.clone(),
                amount: send_amount,
                memo: memo.clone(),
                dry_run,
                policy_destination_override: None,
            };
            let min_target = bal
                .synced_height
                .unwrap_or_else(|| opened.secrets.birthday_height());
            let preview = build_send_preview(
                &conn,
                &plan_in,
                bal.spendable_zat,
                u64::from(tip),
                min_target,
                ZIP317_MIN_FEE_ZATOSHIS,
            )?;
            let json_meta = Some(meta_from_lwd(&lwd_meta));

            if dry_run {
                let human = format!(
                    "Dry-run preview ({})\nRecipient: {} ({})\nPool: {}\nAmount: {} {}\nFee: {} {}\nExpiry height: {}\nPolicy check: passed",
                    preview.wallet,
                    preview.recipient,
                    preview.recipient_kind,
                    preview.target_pool,
                    preview.amount_zec,
                    preview.network.unit_symbol(),
                    preview.fee_zec,
                    preview.network.unit_symbol(),
                    preview.expiry_height
                );
                emit_output_with_meta(json, &preview, json_meta, &human);
            } else {
                let mnemonic = opened.secrets.spending_mnemonic(&opened.entry.name)?;
                let (txid, raw_tx) = build_and_sign_orchard_transaction(
                    &mut opened.db,
                    mnemonic,
                    &to,
                    preview.amount_zat,
                    memo.as_deref(),
                    preview.expiry_height,
                    preview.fee_zat,
                )?;
                let result = broadcast_and_record_spend(
                    &mut client,
                    &conn,
                    &preview,
                    txid,
                    raw_tx,
                    &to,
                    "send",
                )
                .await?;
                let human = format!(
                    "Broadcasted transaction {}\nAmount: {} {}\nFee: {} {}\nRecipient: {}",
                    result.txid,
                    result.amount_zec,
                    preview.network.unit_symbol(),
                    result.fee_zec,
                    preview.network.unit_symbol(),
                    result.recipient
                );
                emit_output_with_meta(json, &result, json_meta, &human);
            }
        }
        Command::Shield { dry_run } => {
            let mut opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Exclusive,
                &cred_store,
                &cred_inputs,
            )?;
            opened.ensure_spending_capable("shield transparent funds")?;
            let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
            if bal.transparent_zat <= ZIP317_MIN_FEE_ZATOSHIS {
                return Err(ZecliError::Usage(format!(
                    "no shieldable transparent balance above minimum fee ({} {})",
                    format_zatoshis(bal.transparent_zat),
                    bal.unit
                )));
            }
            if dry_run {
                let payload = serde_json::json!({
                    "wallet": opened.entry.name,
                    "transparent_zat": bal.transparent_zat,
                    "estimated_fee_zat": ZIP317_MIN_FEE_ZATOSHIS,
                    "dry_run": true,
                });
                emit_output(
                    json,
                    &payload,
                    &format!(
                        "Dry-run shieldable transparent balance: {} {} (fee: {} {})",
                        format_zatoshis(bal.transparent_zat),
                        bal.unit,
                        format_zatoshis(ZIP317_MIN_FEE_ZATOSHIS),
                        bal.unit
                    ),
                );
            } else {
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
                let wallet_eps = opened.entry.configured_lwd_endpoints();
                let endpoints = resolve_endpoints_for_network(
                    &data_dir,
                    cli.lwd.as_deref(),
                    &cli.lwd_fallbacks,
                    &wallet_eps,
                    opened.entry.network,
                )?;
                let local_tip = opened
                    .db
                    .chain_height()
                    .map_err(|e| {
                        ZecliError::Storage(format!("failed to read local chain height: {e}"))
                    })?
                    .map(u32::from)
                    .unwrap_or(0);
                let backend_mode =
                    resolve_effective_backend(&data_dir, cli.backend, opened.entry.backend)?;
                let (mut client, _, lwd_meta) = connect_verified_backend_with_fallback(
                    &endpoints,
                    opened.entry.network,
                    local_tip,
                    &transport,
                    backend_mode,
                )
                .await?;
                let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                let min_target = bal
                    .synced_height
                    .unwrap_or_else(|| opened.secrets.birthday_height());
                let expiry = compute_bounded_expiry_height_for_network(
                    u64::from(tip),
                    min_target,
                    opened.entry.network,
                )?;
                let mnemonic = zeroize::Zeroizing::new(
                    opened
                        .secrets
                        .spending_mnemonic(&opened.entry.name)?
                        .to_string(),
                );
                let signed = build_and_sign_shielding_transactions(
                    &mut opened.db,
                    &mnemonic,
                    u32::from(expiry),
                )?;
                let mut txids = Vec::with_capacity(signed.len());
                for (txid, raw_tx) in signed {
                    broadcast_raw_tx(&mut client, raw_tx).await?;
                    txids.push(txid);
                }
                let payload = serde_json::json!({
                    "wallet": opened.entry.name,
                    "shielded_txids": txids,
                    "dry_run": false,
                });
                emit_output_with_meta(
                    json,
                    &payload,
                    Some(meta_from_lwd(&lwd_meta)),
                    &format!(
                        "Broadcasted {} shielding transaction(s): {}",
                        txids.len(),
                        txids.join(", ")
                    ),
                );
            }
        }
        Command::History { limit } => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
            let txs = list_transactions(&conn, limit)?;
            let human = if txs.is_empty() {
                "No transactions recorded.".to_string()
            } else {
                txs.iter()
                    .map(|t| {
                        format!(
                            "{} {} {} (height: {:?})",
                            t.txid, t.direction, t.amount_zec, t.mined_height
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &txs, &human);
        }
        Command::Tx { txid } => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
            let tx = get_transaction(&conn, &txid)?;
            let human = format!(
                "Txid: {}\nDirection: {}\nAmount: {} ZEC\nMined height: {:?}\nMemos: {}",
                tx.txid,
                tx.direction,
                tx.amount_zec,
                tx.mined_height,
                tx.memos.join(" | ")
            );
            emit_output(json, &tx, &human);
        }
        Command::Policy { command } => match command {
            PolicyCommand::Show => {
                let opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Shared,
                    &cred_store,
                    &cred_inputs,
                )?;
                let conn =
                    open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                let policy = load_policy(&conn)?;
                let human = if policy.is_empty() {
                    format!(
                        "Wallet '{}' has no soft spending guardrails configured.",
                        opened.entry.name
                    )
                } else {
                    format!(
                        "Wallet '{}' soft guardrails:\n  max_tx_zec: {:?}\n  max_24h_zec: {:?}\n  allow_destinations: {:?}",
                        opened.entry.name,
                        policy.max_tx_zatoshis.map(format_zatoshis),
                        policy.max_24h_zatoshis.map(format_zatoshis),
                        policy.allow_destinations
                    )
                };
                emit_output(json, &policy, &human);
            }
            PolicyCommand::Set {
                max_tx_zec,
                max_24h_zec,
                allow_destinations,
            } => {
                if max_tx_zec.is_none() && max_24h_zec.is_none() && allow_destinations.is_empty() {
                    return Err(ZecliError::Usage(
                        "pass at least one guardrail flag (--max-tx-zec, --max-24h-zec, or --allow-dest); use `policy clear` to remove all guardrails".into(),
                    ));
                }
                let opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Exclusive,
                    &cred_store,
                    &cred_inputs,
                )?;
                let conn =
                    open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                // Merge explicitly supplied fields onto the existing policy so updating one guardrail
                // never silently disables previously configured caps.
                let existing = load_policy(&conn)?;
                let new_policy = WalletPolicy {
                    max_tx_zatoshis: match max_tx_zec.as_deref() {
                        Some(v) => Some(parse_zec_to_zatoshis(v)?),
                        None => existing.max_tx_zatoshis,
                    },
                    max_24h_zatoshis: match max_24h_zec.as_deref() {
                        Some(v) => Some(parse_zec_to_zatoshis(v)?),
                        None => existing.max_24h_zatoshis,
                    },
                    allow_destinations: if allow_destinations.is_empty() {
                        existing.allow_destinations
                    } else {
                        allow_destinations
                    },
                    updated_at: None,
                };
                let saved = save_policy(&conn, &new_policy)?;
                emit_output(
                    json,
                    &saved,
                    &format!(
                        "Updated soft spending guardrails for '{}'.",
                        opened.entry.name
                    ),
                );
            }
            PolicyCommand::Clear => {
                let opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Exclusive,
                    &cred_store,
                    &cred_inputs,
                )?;
                let conn =
                    open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                clear_policy(&conn)?;
                emit_output(
                    json,
                    &serde_json::json!({ "wallet": opened.entry.name, "policy_cleared": true }),
                    &format!(
                        "Cleared soft spending guardrails for '{}'.",
                        opened.entry.name
                    ),
                );
            }
        },
        Command::Config { command } => match command {
            ConfigCommand::Lwd { command } => match command {
                LwdConfigCommand::Show { network } => {
                    let global_cfg = GlobalConfig::load(&data_dir)?;
                    let idx = WalletIndex::load(&data_dir)?;
                    let wallet_scope = if let Some(ref wname) = cli.wallet {
                        let entry = idx.resolve(Some(wname))?;
                        Some(serde_json::json!({
                            "wallet": entry.name,
                            "network": entry.network,
                            "endpoints": entry.configured_lwd_endpoints(),
                        }))
                    } else {
                        None
                    };
                    let global_map = if let Some(net) = network {
                        serde_json::json!({ net.as_str(): global_cfg.endpoints_for(net) })
                    } else {
                        serde_json::json!(global_cfg.lwd_endpoints)
                    };
                    let payload = serde_json::json!({
                        "global": global_map,
                        "wallet": wallet_scope,
                    });
                    let human = format!(
                        "Global lightwalletd endpoints: {}\nWallet override: {}",
                        payload["global"], payload["wallet"]
                    );
                    emit_output(json, &payload, &human);
                }
                LwdConfigCommand::Set { network, endpoints } => {
                    if let Some(ref wname) = cli.wallet {
                        let saved = WalletIndex::with_exclusive_lock(&data_dir, |idx| {
                            let target_net = idx.resolve(Some(wname))?.network;
                            let validated = validate_lwd_endpoint_list(&endpoints, target_net)?;
                            if validated.is_empty() {
                                return Err(ZecliError::Usage(
                                    "provide at least one valid lightwalletd endpoint URL".into(),
                                ));
                            }
                            idx.set_lwd_endpoints(wname, validated.clone())?;
                            Ok(validated)
                        })?;
                        let payload = serde_json::json!({
                            "scope": "wallet",
                            "wallet": wname,
                            "endpoints": saved,
                        });
                        emit_output(
                            json,
                            &payload,
                            &format!(
                                "Updated lightwalletd endpoints for wallet '{wname}': {}",
                                saved.join(", ")
                            ),
                        );
                    } else {
                        let saved = GlobalConfig::with_exclusive_lock(&data_dir, |cfg| {
                            cfg.set_endpoints(network, &endpoints)
                        })?;
                        let payload = serde_json::json!({
                            "scope": "global",
                            "network": network,
                            "endpoints": saved,
                        });
                        emit_output(
                            json,
                            &payload,
                            &format!(
                                "Updated global {} lightwalletd endpoints: {}",
                                network.as_str(),
                                saved.join(", ")
                            ),
                        );
                    }
                }
                LwdConfigCommand::Clear { network } => {
                    if let Some(ref wname) = cli.wallet {
                        WalletIndex::with_exclusive_lock(&data_dir, |idx| {
                            idx.set_lwd_endpoints(wname, Vec::new())
                        })?;
                        emit_output(
                            json,
                            &serde_json::json!({
                                "scope": "wallet",
                                "wallet": wname,
                                "cleared": true,
                            }),
                            &format!("Cleared lightwalletd endpoints for wallet '{wname}'."),
                        );
                    } else {
                        GlobalConfig::with_exclusive_lock(&data_dir, |cfg| {
                            cfg.clear_endpoints(network);
                            Ok(())
                        })?;
                        emit_output(
                            json,
                            &serde_json::json!({
                                "scope": "global",
                                "network": network,
                                "cleared": true,
                            }),
                            &format!(
                                "Cleared global {} lightwalletd endpoints.",
                                network.as_str()
                            ),
                        );
                    }
                }
            },
            ConfigCommand::Backend { command } => match command {
                BackendConfigCommand::Show => {
                    let global_cfg = GlobalConfig::load(&data_dir)?;
                    let idx = WalletIndex::load(&data_dir)?;
                    let wallet_scope = if let Some(ref wname) = cli.wallet {
                        let entry = idx.resolve(Some(wname))?;
                        Some(serde_json::json!({
                            "wallet": entry.name,
                            "backend": entry.backend,
                            "effective": resolve_backend_mode(cli.backend, entry.backend, global_cfg.backend_mode()),
                        }))
                    } else {
                        None
                    };
                    let payload = serde_json::json!({
                        "global": global_cfg.backend_mode().unwrap_or(BackendMode::Auto),
                        "global_explicit": global_cfg.backend_mode(),
                        "wallet": wallet_scope,
                    });
                    let human = format!(
                        "Global backend mode: {}\nWallet override: {}",
                        payload["global"], payload["wallet"]
                    );
                    emit_output(json, &payload, &human);
                }
                BackendConfigCommand::Set { mode } => {
                    if let Some(ref wname) = cli.wallet {
                        WalletIndex::with_exclusive_lock(&data_dir, |idx| {
                            idx.set_backend(wname, Some(mode))
                        })?;
                        let payload = serde_json::json!({
                            "scope": "wallet",
                            "wallet": wname,
                            "backend": mode,
                        });
                        emit_output(
                            json,
                            &payload,
                            &format!(
                                "Updated backend mode for wallet '{wname}' to '{}'.",
                                mode.as_str()
                            ),
                        );
                    } else {
                        GlobalConfig::with_exclusive_lock(&data_dir, |cfg| {
                            cfg.set_backend(mode);
                            Ok(())
                        })?;
                        let payload = serde_json::json!({
                            "scope": "global",
                            "backend": mode,
                        });
                        emit_output(
                            json,
                            &payload,
                            &format!("Updated global backend mode to '{}'.", mode.as_str()),
                        );
                    }
                }
                BackendConfigCommand::Clear => {
                    if let Some(ref wname) = cli.wallet {
                        WalletIndex::with_exclusive_lock(&data_dir, |idx| {
                            idx.set_backend(wname, None)
                        })?;
                        emit_output(
                            json,
                            &serde_json::json!({
                                "scope": "wallet",
                                "wallet": wname,
                                "cleared": true,
                            }),
                            &format!("Cleared backend mode override for wallet '{wname}'."),
                        );
                    } else {
                        GlobalConfig::with_exclusive_lock(&data_dir, |cfg| {
                            cfg.clear_backend();
                            Ok(())
                        })?;
                        emit_output(
                            json,
                            &serde_json::json!({
                                "scope": "global",
                                "cleared": true,
                            }),
                            "Cleared global backend mode (reverted to auto).",
                        );
                    }
                }
            },
            ConfigCommand::Swap { command } => match command {
                SwapConfigCommand::Show => {
                    let global_cfg = GlobalConfig::load(&data_dir)?;
                    let effective = global_cfg
                        .swap_provider()
                        .unwrap_or(SwapProviderKind::NearIntents);
                    let payload = serde_json::json!({
                        "global": effective,
                        "global_explicit": global_cfg.swap_provider(),
                    });
                    emit_output(
                        json,
                        &payload,
                        &format!("Default swap provider: {}", effective.as_str()),
                    );
                }
                SwapConfigCommand::Set { provider } => {
                    GlobalConfig::with_exclusive_lock(&data_dir, |cfg| {
                        cfg.set_swap_provider(provider);
                        Ok(())
                    })?;
                    let payload = serde_json::json!({
                        "scope": "global",
                        "swap_provider": provider,
                    });
                    emit_output(
                        json,
                        &payload,
                        &format!("Updated default swap provider to '{}'.", provider.as_str()),
                    );
                }
                SwapConfigCommand::Clear => {
                    GlobalConfig::with_exclusive_lock(&data_dir, |cfg| {
                        cfg.clear_swap_provider();
                        Ok(())
                    })?;
                    emit_output(
                        json,
                        &serde_json::json!({
                            "scope": "global",
                            "cleared": true,
                        }),
                        "Cleared default swap provider (reverted to near-intents).",
                    );
                }
            },
        },
        Command::Backend { command } => match command {
            BackendCommand::Probe {
                network,
                endpoint,
                rpc_cookie_file,
            } => {
                let idx = WalletIndex::load(&data_dir)?;
                let wallet_entry = match cli.wallet.as_deref() {
                    Some(wname) => Some(idx.resolve(Some(wname))?.clone()),
                    None => None,
                };
                let target_net = network
                    .or_else(|| wallet_entry.as_ref().map(|w| w.network))
                    .unwrap_or(WalletNetwork::Main);
                let wallet_backend = wallet_entry.as_ref().and_then(|w| w.backend);
                let backend_mode =
                    resolve_effective_backend(&data_dir, cli.backend, wallet_backend)?;
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;

                if backend_mode == BackendMode::Zebra {
                    let rpc_url = endpoint
                        .or(cli.lwd)
                        .or_else(|| target_net.default_zebra_rpc_url().map(str::to_string))
                        .ok_or_else(|| {
                            ZecliError::Usage(format!(
                                "no default Zebra JSON-RPC URL for {}; pass --endpoint <url>",
                                target_net.as_str()
                            ))
                        })?;
                    let client = ZebraRpcClient::with_transport(
                        &rpc_url,
                        target_net,
                        &transport,
                        rpc_cookie_file.as_deref(),
                    )?;
                    let desc = client.probe_verified(target_net, 0).await?;
                    let meta = JsonMeta {
                        lwd_endpoint: Some(desc.endpoint.clone()),
                        lwd_fallback_used: Some(false),
                        transport: Some(transport.label().to_string()),
                        backend_indexer: Some(desc.indexer.as_str().to_string()),
                        backend_node: Some(desc.full_node.as_str().to_string()),
                    };
                    let human = format!(
                        "Backend probe OK ({})\nIndexer: {} | Node: {} ({})\nChain: {} | Tip: {} | Branch: {} ({})\nDefault tx expiry delta: {} blocks | Compact sync: {}",
                        desc.endpoint,
                        desc.indexer.as_str(),
                        desc.full_node.as_str(),
                        desc.node_subversion,
                        desc.chain_name,
                        desc.block_height,
                        desc.consensus_branch_id,
                        desc.upgrade.active_upgrade,
                        desc.upgrade.default_tx_expiry_delta,
                        desc.capabilities.compact_block_sync
                    );
                    emit_output_with_meta(json, &desc, Some(meta), &human);
                } else {
                    let wallet_eps = wallet_entry
                        .as_ref()
                        .map(|w| w.configured_lwd_endpoints())
                        .unwrap_or_default();
                    let primary_override = endpoint.as_deref().or(cli.lwd.as_deref());
                    let endpoints = resolve_endpoints_for_network(
                        &data_dir,
                        primary_override,
                        &cli.lwd_fallbacks,
                        &wallet_eps,
                        target_net,
                    )?;
                    let (_client, _info, lwd_meta) = connect_verified_backend_with_fallback(
                        &endpoints,
                        target_net,
                        0,
                        &transport,
                        backend_mode,
                    )
                    .await?;
                    let desc = lwd_meta.descriptor.clone();
                    let human = format!(
                        "Backend probe OK ({})\nIndexer: {} ({}) | Node: {} ({})\nChain: {} | Tip: {} | Branch: {} ({})\nDefault tx expiry delta: {} blocks | Compact sync: {}",
                        desc.endpoint,
                        desc.indexer.as_str(),
                        desc.vendor,
                        desc.full_node.as_str(),
                        desc.node_subversion,
                        desc.chain_name,
                        desc.block_height,
                        desc.consensus_branch_id,
                        desc.upgrade.active_upgrade,
                        desc.upgrade.default_tx_expiry_delta,
                        desc.capabilities.compact_block_sync
                    );
                    emit_output_with_meta(json, &desc, Some(meta_from_lwd(&lwd_meta)), &human);
                }
            }
            BackendCommand::Upgrades { network, height } => {
                let schedule = network_upgrade_schedule(network);
                let at_height = height.map(|h| network_upgrade_info(network, h));
                let payload = serde_json::json!({
                    "network": network,
                    "at_height": at_height,
                    "schedule": schedule,
                });
                let mut lines = vec![format!(
                    "Zcash network upgrades ({}) from librustzcash:",
                    network.as_str()
                )];
                for entry in &schedule {
                    let h_str = entry
                        .activation_height
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "unscheduled".to_string());
                    lines.push(format!(
                        "  {:10} branch={}  activation={:<10} expiry_delta={} blocks",
                        entry.name, entry.branch_id, h_str, entry.default_tx_expiry_delta
                    ));
                }
                if let Some(ref info) = at_height {
                    lines.push(format!(
                        "At height {}: active={} ({}), expiry_delta={} blocks, next={:?} ({:?})",
                        info.height,
                        info.active_upgrade,
                        info.active_branch_id,
                        info.default_tx_expiry_delta,
                        info.next_upgrade,
                        info.next_upgrade_height
                    ));
                }
                emit_output(json, &payload, &lines.join("\n"));
            }
        },
        Command::Envelope { command } => match command {
            EnvelopeCommand::Create {
                name,
                parent,
                auth_mode,
                birthday,
                label,
                fund_zec,
                max_tx_zec,
                max_24h_zec,
                allow_destinations,
                child_password_file,
                dry_run,
            } => {
                let idx = WalletIndex::load(&data_dir)?;
                let parent_entry = idx
                    .resolve(parent.as_deref().or(cli.wallet.as_deref()))?
                    .clone();
                if parent_entry.watch_only {
                    return Err(ZecliError::Usage(format!(
                        "parent wallet '{}' is watch-only and cannot sponsor petty-cash envelopes",
                        parent_entry.name
                    )));
                }
                config::validate_wallet_name(&name)?;
                if idx.find(&name).is_some() {
                    return Err(ZecliError::Usage(format!("wallet '{name}' already exists")));
                }

                let policy = WalletPolicy {
                    max_tx_zatoshis: max_tx_zec
                        .as_deref()
                        .map(parse_zec_to_zatoshis)
                        .transpose()?,
                    max_24h_zatoshis: max_24h_zec
                        .as_deref()
                        .map(parse_zec_to_zatoshis)
                        .transpose()?,
                    allow_destinations,
                    updated_at: None,
                };
                let fund_zat = fund_zec.as_deref().map(parse_zec_to_zatoshis).transpose()?;

                if dry_run {
                    let funding_preview = if let Some(amt_zat) = fund_zat {
                        let parent_opened = open_wallet(
                            &data_dir,
                            Some(&parent_entry.name),
                            LockKind::Shared,
                            &cred_store,
                            &cred_inputs,
                        )?;
                        let bal = read_wallet_balance(
                            &parent_opened.entry.name,
                            parent_opened.entry.network,
                            &parent_opened.db,
                        )?;
                        let placeholder_addr = get_default_shielded_address(&parent_opened.db)?;
                        let conn = open_encrypted_connection(
                            &parent_opened.paths.db_path,
                            parent_opened.secrets.db_key(),
                        )?;
                        let min_target = bal
                            .synced_height
                            .unwrap_or_else(|| parent_opened.secrets.birthday_height());
                        let local_tip = parent_opened
                            .db
                            .chain_height()
                            .map_err(|e| {
                                ZecliError::Storage(format!(
                                    "failed to read local chain height: {e}"
                                ))
                            })?
                            .map(u32::from)
                            .unwrap_or(min_target);
                        let plan_in = SendPlanInput {
                            wallet_name: parent_opened.entry.name.clone(),
                            network: parent_opened.entry.network,
                            recipient: placeholder_addr,
                            amount: SendAmount::Exact(amt_zat),
                            memo: label.clone(),
                            dry_run: true,
                            policy_destination_override: Some(format!("envelope:{name}")),
                        };
                        Some(build_send_preview(
                            &conn,
                            &plan_in,
                            bal.spendable_zat,
                            u64::from(local_tip),
                            min_target,
                            ZIP317_MIN_FEE_ZATOSHIS,
                        )?)
                    } else {
                        None
                    };
                    let res = EnvelopeCreateResult {
                        child_wallet: name.clone(),
                        parent_wallet: parent_entry.name.clone(),
                        network: parent_entry.network,
                        auth_mode,
                        label,
                        dry_run: true,
                        policy,
                        created: None,
                        funding_preview,
                        funding_tx: None,
                    };
                    let human = format!(
                        "Dry-run envelope preview: '{}' under parent '{}' ({})",
                        res.child_wallet,
                        res.parent_wallet,
                        res.network.as_str()
                    );
                    emit_output(json, &res, &human);
                } else {
                    let (resolved_birthday, treestate, mut lwd_meta) = match birthday {
                        Some(h) => (Some(h), None, None),
                        None if parent_entry.network != WalletNetwork::Regtest => {
                            let transport = NetworkTransport::from_cli(
                                cli.proxy.as_deref(),
                                cli.tor,
                                &data_dir,
                            )
                            .await?;
                            let parent_eps = parent_entry.configured_lwd_endpoints();
                            let endpoints = resolve_endpoints_for_network(
                                &data_dir,
                                cli.lwd.as_deref(),
                                &cli.lwd_fallbacks,
                                &parent_eps,
                                parent_entry.network,
                            )?;
                            let backend_mode = resolve_effective_backend(
                                &data_dir,
                                cli.backend,
                                parent_entry.backend,
                            )?;
                            let (mut client, _, meta) = connect_verified_backend_with_fallback(
                                &endpoints,
                                parent_entry.network,
                                0,
                                &transport,
                                backend_mode,
                            )
                            .await?;
                            let tip =
                                validate_wire_height(client.get_latest_block().await?.height)?;
                            let bday = tip.saturating_sub(10).max(1);
                            let ts = client
                                .get_tree_state(u64::from(bday.saturating_sub(1)))
                                .await?;
                            (Some(bday), Some(ts), Some(meta_from_lwd(&meta)))
                        }
                        None => (None, None, None),
                    };

                    let child_creds =
                        resolve_child_credential_inputs(child_password_file, &cred_inputs);
                    let (summary, applied_policy) = create_scoped_envelope_wallet(
                        &data_dir,
                        &parent_entry.name,
                        &name,
                        auth_mode,
                        resolved_birthday,
                        treestate,
                        label.clone(),
                        &policy,
                        &cred_store,
                        &child_creds,
                    )?;

                    let funding_tx = if let Some(amt_zat) = fund_zat {
                        let mut parent_opened = open_wallet(
                            &data_dir,
                            Some(&parent_entry.name),
                            LockKind::Exclusive,
                            &cred_store,
                            &cred_inputs,
                        )?;
                        let bal = read_wallet_balance(
                            &parent_opened.entry.name,
                            parent_opened.entry.network,
                            &parent_opened.db,
                        )?;
                        let transport =
                            NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir)
                                .await?;
                        let parent_eps = parent_opened.entry.configured_lwd_endpoints();
                        let endpoints = resolve_endpoints_for_network(
                            &data_dir,
                            cli.lwd.as_deref(),
                            &cli.lwd_fallbacks,
                            &parent_eps,
                            parent_opened.entry.network,
                        )?;
                        let local_tip = parent_opened
                            .db
                            .chain_height()
                            .map_err(|e| {
                                ZecliError::Storage(format!(
                                    "failed to read local chain height: {e}"
                                ))
                            })?
                            .map(u32::from)
                            .unwrap_or(0);
                        let backend_mode = resolve_effective_backend(
                            &data_dir,
                            cli.backend,
                            parent_opened.entry.backend,
                        )?;
                        let (mut client, _, meta) = connect_verified_backend_with_fallback(
                            &endpoints,
                            parent_opened.entry.network,
                            local_tip,
                            &transport,
                            backend_mode,
                        )
                        .await?;
                        lwd_meta = Some(meta_from_lwd(&meta));
                        let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                        let conn = open_encrypted_connection(
                            &parent_opened.paths.db_path,
                            parent_opened.secrets.db_key(),
                        )?;
                        let min_target = bal
                            .synced_height
                            .unwrap_or_else(|| parent_opened.secrets.birthday_height());
                        let plan_in = SendPlanInput {
                            wallet_name: parent_opened.entry.name.clone(),
                            network: parent_opened.entry.network,
                            recipient: summary.default_address.clone(),
                            amount: SendAmount::Exact(amt_zat),
                            memo: None,
                            dry_run: false,
                            policy_destination_override: None,
                        };
                        let preview = build_send_preview(
                            &conn,
                            &plan_in,
                            bal.spendable_zat,
                            u64::from(tip),
                            min_target,
                            ZIP317_MIN_FEE_ZATOSHIS,
                        )?;
                        let mnemonic = parent_opened
                            .secrets
                            .spending_mnemonic(&parent_opened.entry.name)?;
                        let (txid, raw_tx) = build_and_sign_orchard_transaction(
                            &mut parent_opened.db,
                            mnemonic,
                            &summary.default_address,
                            preview.amount_zat,
                            None,
                            preview.expiry_height,
                            preview.fee_zat,
                        )?;
                        Some(
                            broadcast_and_record_spend(
                                &mut client,
                                &conn,
                                &preview,
                                txid,
                                raw_tx,
                                &summary.default_address,
                                "envelope-fund",
                            )
                            .await?,
                        )
                    } else {
                        None
                    };

                    let res = EnvelopeCreateResult {
                        child_wallet: summary.name.clone(),
                        parent_wallet: parent_entry.name.clone(),
                        network: summary.network,
                        auth_mode: summary.auth_mode,
                        label,
                        dry_run: false,
                        policy: applied_policy,
                        created: Some(summary.clone()),
                        funding_preview: None,
                        funding_tx,
                    };
                    let human = format!(
                        "Created petty-cash envelope '{}' under parent '{}' ({})\nShielded address: {}",
                        res.child_wallet,
                        res.parent_wallet,
                        res.network.as_str(),
                        summary.default_address
                    );
                    emit_output_with_meta(json, &res, lwd_meta, &human);
                }
            }
            EnvelopeCommand::List { parent } => {
                let envs = list_envelopes(&data_dir, parent.as_deref())?;
                let human = if envs.is_empty() {
                    "No child petty-cash envelopes registered.".to_string()
                } else {
                    envs.iter()
                        .map(|e| {
                            let lbl = e
                                .label
                                .as_deref()
                                .map(|l| format!(" \"{l}\""))
                                .unwrap_or_default();
                            format!(
                                "{} -> parent: {} ({}, {}){lbl}",
                                e.name,
                                e.parent_wallet,
                                e.network.as_str(),
                                e.auth_mode.as_str()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                emit_output(json, &envs, &human);
            }
            EnvelopeCommand::Sweep {
                name,
                child_password_file,
                dry_run,
            } => {
                let idx = WalletIndex::load(&data_dir)?;
                let child_entry = idx.resolve(Some(&name))?.clone();
                let parent_name = child_entry.parent_wallet.clone().ok_or_else(|| {
                    ZecliError::Usage(format!(
                        "wallet '{name}' is not a child petty-cash envelope (no parent wallet recorded)"
                    ))
                })?;
                let child_creds =
                    resolve_child_credential_inputs(child_password_file, &cred_inputs);

                let parent_opened = open_wallet(
                    &data_dir,
                    Some(&parent_name),
                    LockKind::Shared,
                    &cred_store,
                    &cred_inputs,
                )?;
                let parent_addr = get_default_shielded_address(&parent_opened.db)?;
                drop(parent_opened);

                let mut child_opened = open_wallet(
                    &data_dir,
                    Some(&name),
                    LockKind::Exclusive,
                    &cred_store,
                    &child_creds,
                )?;
                child_opened.ensure_spending_capable("sweep child envelope")?;
                let bal = read_wallet_balance(
                    &child_opened.entry.name,
                    child_opened.entry.network,
                    &child_opened.db,
                )?;
                let min_target = bal
                    .synced_height
                    .unwrap_or_else(|| child_opened.secrets.birthday_height());

                if dry_run {
                    let local_tip = child_opened
                        .db
                        .chain_height()
                        .map_err(|e| {
                            ZecliError::Storage(format!("failed to read local chain height: {e}"))
                        })?
                        .map(u32::from)
                        .unwrap_or(min_target);
                    let preview = plan_envelope_sweep(
                        &name,
                        &parent_name,
                        &parent_addr,
                        child_opened.entry.network,
                        bal.spendable_zat,
                        u64::from(local_tip),
                        min_target,
                        ZIP317_MIN_FEE_ZATOSHIS,
                    )?;
                    let human = format!(
                        "Dry-run sweep preview: '{}' -> '{}'\nAmount: {} {} (fee: {} {})\nParent address: {}\nExpiry height: {}",
                        preview.child_wallet,
                        preview.parent_wallet,
                        preview.sweep_amount_zec,
                        preview.network.unit_symbol(),
                        preview.fee_zec,
                        preview.network.unit_symbol(),
                        preview.parent_address,
                        preview.expiry_height
                    );
                    emit_output(json, &preview, &human);
                } else {
                    let transport =
                        NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir)
                            .await?;
                    let wallet_eps = child_opened.entry.configured_lwd_endpoints();
                    let endpoints = resolve_endpoints_for_network(
                        &data_dir,
                        cli.lwd.as_deref(),
                        &cli.lwd_fallbacks,
                        &wallet_eps,
                        child_opened.entry.network,
                    )?;
                    let local_tip = child_opened
                        .db
                        .chain_height()
                        .map_err(|e| {
                            ZecliError::Storage(format!("failed to read local chain height: {e}"))
                        })?
                        .map(u32::from)
                        .unwrap_or(0);
                    let backend_mode = resolve_effective_backend(
                        &data_dir,
                        cli.backend,
                        child_opened.entry.backend,
                    )?;
                    let (mut client, _, lwd_meta) = connect_verified_backend_with_fallback(
                        &endpoints,
                        child_opened.entry.network,
                        local_tip,
                        &transport,
                        backend_mode,
                    )
                    .await?;
                    let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                    let preview = plan_envelope_sweep(
                        &name,
                        &parent_name,
                        &parent_addr,
                        child_opened.entry.network,
                        bal.spendable_zat,
                        u64::from(tip),
                        min_target,
                        ZIP317_MIN_FEE_ZATOSHIS,
                    )?;
                    let mnemonic = child_opened
                        .secrets
                        .spending_mnemonic(&child_opened.entry.name)?;
                    let (txid, raw_tx) = build_and_sign_orchard_transaction(
                        &mut child_opened.db,
                        mnemonic,
                        &parent_addr,
                        preview.sweep_amount_zat,
                        None,
                        preview.expiry_height,
                        preview.fee_zat,
                    )?;
                    broadcast_raw_tx(&mut client, raw_tx).await?;
                    let conn = open_encrypted_connection(
                        &child_opened.paths.db_path,
                        child_opened.secrets.db_key(),
                    )?;
                    record_spend(
                        &conn,
                        &txid,
                        preview.sweep_amount_zat,
                        &parent_addr,
                        "envelope-sweep",
                        chrono::Utc::now().timestamp(),
                    )?;
                    let res = EnvelopeSweepResult {
                        child_wallet: name,
                        parent_wallet: parent_name,
                        parent_address: parent_addr,
                        network: child_opened.entry.network,
                        txid: txid.clone(),
                        amount_zat: preview.sweep_amount_zat,
                        amount_zec: preview.sweep_amount_zec,
                        fee_zat: preview.fee_zat,
                        fee_zec: preview.fee_zec,
                        expiry_height: preview.expiry_height,
                    };
                    let human = format!(
                        "Swept '{}' -> '{}' ({} {})\nTxid: {}",
                        res.child_wallet,
                        res.parent_wallet,
                        res.amount_zec,
                        res.network.unit_symbol(),
                        res.txid
                    );
                    emit_output_with_meta(json, &res, Some(meta_from_lwd(&lwd_meta)), &human);
                }
            }
            EnvelopeCommand::Retire {
                name,
                yes,
                sweep,
                force_nonempty,
                child_password_file,
            } => {
                if !yes {
                    return Err(ZecliError::Usage(
                        "retiring a child envelope is destructive; pass `--yes` to confirm".into(),
                    ));
                }
                let child_creds =
                    resolve_child_credential_inputs(child_password_file, &cred_inputs);
                let mut sweep_txid = None;
                let mut lwd_meta = None;

                if sweep {
                    let idx = WalletIndex::load(&data_dir)?;
                    let child_entry = idx.resolve(Some(&name))?.clone();
                    let parent_name = child_entry.parent_wallet.clone().ok_or_else(|| {
                        ZecliError::Usage(format!(
                            "wallet '{name}' is not a child petty-cash envelope; use `zecli wallet delete` for root wallets"
                        ))
                    })?;
                    let mut child_opened = open_wallet(
                        &data_dir,
                        Some(&name),
                        LockKind::Exclusive,
                        &cred_store,
                        &child_creds,
                    )?;
                    child_opened.ensure_spending_capable("sweep child envelope before retire")?;
                    let bal = read_wallet_balance(
                        &child_opened.entry.name,
                        child_opened.entry.network,
                        &child_opened.db,
                    )?;
                    if !force_nonempty && (bal.pending_zat > 0 || bal.transparent_zat > 0) {
                        return Err(ZecliError::Usage(format!(
                            "child envelope '{name}' has non-zero pending ({}) or transparent ({}) balance that cannot be swept immediately; wait for confirmation or pass `--force-nonempty`",
                            bal.pending, bal.transparent
                        )));
                    }
                    if has_sweepable_balance(bal.spendable_zat) {
                        let parent_opened = open_wallet(
                            &data_dir,
                            Some(&parent_name),
                            LockKind::Shared,
                            &cred_store,
                            &cred_inputs,
                        )?;
                        let parent_addr = get_default_shielded_address(&parent_opened.db)?;
                        drop(parent_opened);

                        let transport =
                            NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir)
                                .await?;
                        let wallet_eps = child_opened.entry.configured_lwd_endpoints();
                        let endpoints = resolve_endpoints_for_network(
                            &data_dir,
                            cli.lwd.as_deref(),
                            &cli.lwd_fallbacks,
                            &wallet_eps,
                            child_opened.entry.network,
                        )?;
                        let local_tip = child_opened
                            .db
                            .chain_height()
                            .map_err(|e| {
                                ZecliError::Storage(format!(
                                    "failed to read local chain height: {e}"
                                ))
                            })?
                            .map(u32::from)
                            .unwrap_or(0);
                        let backend_mode = resolve_effective_backend(
                            &data_dir,
                            cli.backend,
                            child_opened.entry.backend,
                        )?;
                        let (mut client, _, meta) = connect_verified_backend_with_fallback(
                            &endpoints,
                            child_opened.entry.network,
                            local_tip,
                            &transport,
                            backend_mode,
                        )
                        .await?;
                        lwd_meta = Some(meta_from_lwd(&meta));
                        let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                        let min_target = bal
                            .synced_height
                            .unwrap_or_else(|| child_opened.secrets.birthday_height());
                        let preview = plan_envelope_sweep(
                            &name,
                            &parent_name,
                            &parent_addr,
                            child_opened.entry.network,
                            bal.spendable_zat,
                            u64::from(tip),
                            min_target,
                            ZIP317_MIN_FEE_ZATOSHIS,
                        )?;
                        let mnemonic = child_opened
                            .secrets
                            .spending_mnemonic(&child_opened.entry.name)?;
                        let (txid, raw_tx) = build_and_sign_orchard_transaction(
                            &mut child_opened.db,
                            mnemonic,
                            &parent_addr,
                            preview.sweep_amount_zat,
                            None,
                            preview.expiry_height,
                            preview.fee_zat,
                        )?;
                        broadcast_raw_tx(&mut client, raw_tx).await?;
                        sweep_txid = Some(txid);
                    }
                    drop(child_opened);
                }

                let res = retire_envelope_wallet(
                    &data_dir,
                    &name,
                    yes,
                    force_nonempty,
                    sweep_txid,
                    &cred_store,
                    &child_creds,
                )?;
                let human = format!(
                    "Retired child envelope '{}' (parent: {}, swept: {})",
                    res.child_wallet, res.parent_wallet, res.swept
                );
                emit_output_with_meta(json, &res, lwd_meta, &human);
            }
        },
        Command::Pczt { command } => match command {
            PcztCommand::Create {
                to,
                amount,
                out,
                memo,
                expiry_height,
                signer_out,
                signer_view,
            } => {
                // Phase 1 works on BOTH watch-only UFVK wallets and full wallets (zero spending keys).
                let mut opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Exclusive,
                    &cred_store,
                    &cred_inputs,
                )?;
                let amount_zat = parse_zec_to_zatoshis(&amount)?;
                validate_recipient_and_memo(&to, opened.entry.network, memo.as_deref())?;

                let (resolved_expiry, lwd_meta) = if let Some(exp) = expiry_height {
                    (exp, None)
                } else {
                    let transport =
                        NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir)
                            .await?;
                    let wallet_eps = opened.entry.configured_lwd_endpoints();
                    let endpoints = resolve_endpoints_for_network(
                        &data_dir,
                        cli.lwd.as_deref(),
                        &cli.lwd_fallbacks,
                        &wallet_eps,
                        opened.entry.network,
                    )?;
                    let local_tip = opened
                        .db
                        .chain_height()
                        .map_err(|e| {
                            ZecliError::Storage(format!("failed to read local chain height: {e}"))
                        })?
                        .map(u32::from)
                        .unwrap_or(0);
                    let backend_mode =
                        resolve_effective_backend(&data_dir, cli.backend, opened.entry.backend)?;
                    let (mut client, _, meta) = connect_verified_backend_with_fallback(
                        &endpoints,
                        opened.entry.network,
                        local_tip,
                        &transport,
                        backend_mode,
                    )
                    .await?;
                    let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                    let bal =
                        read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
                    let min_target = bal
                        .synced_height
                        .unwrap_or_else(|| opened.secrets.birthday_height());
                    let exp = compute_bounded_expiry_height_for_network(
                        u64::from(tip),
                        min_target,
                        opened.entry.network,
                    )?;
                    (u32::from(exp), Some(meta_from_lwd(&meta)))
                };

                let (pczt, fee_zat) = create_orchard_pczt(
                    &mut opened.db,
                    &to,
                    amount_zat,
                    memo.as_deref(),
                    resolved_expiry,
                    None,
                )?;
                let signer_view_path = if let Some(ref s_out) = signer_out {
                    let redacted = redact_for_external_signer(&pczt, signer_view);
                    write_pczt_file(s_out, redacted)?;
                    Some(s_out.display().to_string())
                } else {
                    None
                };
                let (_bytes, inspection) = write_pczt_file(&out, pczt)?;
                let res = PcztCreateResult {
                    wallet: opened.entry.name,
                    network: opened.entry.network,
                    output_path: out.display().to_string(),
                    signer_view_path,
                    fee_zat,
                    fee_zec: format_zatoshis(fee_zat),
                    inspection,
                };
                let human = format!(
                    "Created ZIP-374 PCZT at {} (fingerprint: {}, fee: {} {})",
                    res.output_path,
                    res.inspection.fingerprint_blake2b,
                    res.fee_zec,
                    res.network.unit_symbol()
                );
                emit_output_with_meta(json, &res, lwd_meta, &human);
            }
            PcztCommand::Inspect { file } => {
                let (pczt, bytes) = read_pczt_file(&file)?;
                let inspection = inspect_pczt(&pczt, &bytes)?;
                let human = format!(
                    "ZIP-374 PCZT ({})\nFingerprint: {}\nTx version: {} | Branch: {} ({}) | Expiry: {}\nOrchard actions: {} (signed: {}, proof: {}) | Ironwood actions: {} (signed: {}, proof: {})\nExternal outputs: {} ({} ZEC) | Ready to extract: {}",
                    file.display(),
                    inspection.fingerprint_blake2b,
                    inspection.tx_version,
                    inspection.consensus_branch_id,
                    inspection.active_upgrade,
                    inspection.expiry_height,
                    inspection.orchard_actions,
                    inspection.orchard_signed_actions,
                    inspection.orchard_proof_present,
                    inspection.ironwood_actions,
                    inspection.ironwood_signed_actions,
                    inspection.ironwood_proof_present,
                    inspection.outputs.len(),
                    inspection.total_external_output_zec,
                    inspection.ready_to_extract
                );
                emit_output(json, &inspection, &human);
            }
            PcztCommand::Prove { file, out } => {
                let (pczt, _bytes) = read_pczt_file(&file)?;
                let proved = prove_pczt(pczt)?;
                let (_out_bytes, inspection) = write_pczt_file(&out, proved)?;
                let payload = serde_json::json!({
                    "output_path": out.display().to_string(),
                    "inspection": inspection,
                });
                let human = format!(
                    "Proved ZIP-374 PCZT -> {} (fingerprint: {}, ready_to_extract: {})",
                    out.display(),
                    payload["inspection"]["fingerprint_blake2b"],
                    payload["inspection"]["ready_to_extract"]
                );
                emit_output(json, &payload, &human);
            }
            PcztCommand::Sign { file, out, prove } => {
                // Phase 3b runs completely offline with spending-key + policy isolation.
                let opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Shared,
                    &cred_store,
                    &cred_inputs,
                )?;
                opened.ensure_spending_capable("sign PCZT")?;
                let (pczt, bytes) = read_pczt_file(&file)?;
                let pre_inspect = inspect_pczt(&pczt, &bytes)?;
                let conn =
                    open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                enforce_signer_policy(&conn, &pre_inspect)?;

                let mnemonic = opened.secrets.spending_mnemonic(&opened.entry.name)?;
                let signer = LocalVaultPcztSigner::new(mnemonic);
                let mut signed = signer.sign_pczt(pczt, opened.entry.network)?;
                if prove {
                    signed = prove_pczt(signed)?;
                }
                let (_out_bytes, inspection) = write_pczt_file(&out, signed)?;
                let res = PcztSignResult {
                    wallet: opened.entry.name,
                    signer_kind: signer.signer_kind().to_string(),
                    output_path: out.display().to_string(),
                    proved: prove,
                    policy_checked: true,
                    inspection,
                };
                let human = format!(
                    "Signed ZIP-374 PCZT with '{}' ({}) -> {} (ready_to_extract: {})",
                    res.wallet, res.signer_kind, res.output_path, res.inspection.ready_to_extract
                );
                emit_output(json, &res, &human);
            }
            PcztCommand::Combine { files, out } => {
                let mut loaded = Vec::with_capacity(files.len());
                for f in &files {
                    let (p, _) = read_pczt_file(f)?;
                    loaded.push(p);
                }
                let combined = combine_pczts(loaded)?;
                let (_out_bytes, inspection) = write_pczt_file(&out, combined)?;
                let payload = serde_json::json!({
                    "inputs": files.len(),
                    "output_path": out.display().to_string(),
                    "inspection": inspection,
                });
                let human = format!(
                    "Combined {} PCZT file(s) -> {} (ready_to_extract: {})",
                    files.len(),
                    out.display(),
                    payload["inspection"]["ready_to_extract"]
                );
                emit_output(json, &payload, &human);
            }
            PcztCommand::Broadcast {
                file,
                network,
                dry_run,
            } => {
                let (pczt, bytes) = read_pczt_file(&file)?;
                let inspection = inspect_pczt(&pczt, &bytes)?;
                if dry_run {
                    let (txid, raw_tx) = extract_pczt_transaction(pczt)?;
                    let res = PcztBroadcastResult {
                        txid,
                        raw_tx_bytes: raw_tx.len(),
                        dry_run: true,
                        broadcasted: false,
                        stored_in_wallet: None,
                        inspection,
                    };
                    let human = format!(
                        "Dry-run PCZT extraction OK\nTxid: {}\nRaw transaction size: {} bytes",
                        res.txid, res.raw_tx_bytes
                    );
                    emit_output(json, &res, &human);
                } else if cli.wallet.is_some() || network.is_none() {
                    let mut opened = open_wallet(
                        &data_dir,
                        cli.wallet.as_deref(),
                        LockKind::Exclusive,
                        &cred_store,
                        &cred_inputs,
                    )?;
                    let transport =
                        NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir)
                            .await?;
                    let wallet_eps = opened.entry.configured_lwd_endpoints();
                    let endpoints = resolve_endpoints_for_network(
                        &data_dir,
                        cli.lwd.as_deref(),
                        &cli.lwd_fallbacks,
                        &wallet_eps,
                        opened.entry.network,
                    )?;
                    let local_tip = opened
                        .db
                        .chain_height()
                        .map_err(|e| {
                            ZecliError::Storage(format!("failed to read local chain height: {e}"))
                        })?
                        .map(u32::from)
                        .unwrap_or(0);
                    let backend_mode =
                        resolve_effective_backend(&data_dir, cli.backend, opened.entry.backend)?;
                    let (mut client, _, lwd_meta) = connect_verified_backend_with_fallback(
                        &endpoints,
                        opened.entry.network,
                        local_tip,
                        &transport,
                        backend_mode,
                    )
                    .await?;
                    let (txid, raw_tx) = extract_and_store_pczt_transaction(&mut opened.db, pczt)?;
                    let raw_len = raw_tx.len();
                    broadcast_raw_tx(&mut client, raw_tx).await?;
                    let conn =
                        open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                    let dest_label = inspection
                        .outputs
                        .first()
                        .map(|o| o.address.as_str())
                        .unwrap_or("pczt");
                    record_spend(
                        &conn,
                        &txid,
                        inspection.total_external_output_zat,
                        dest_label,
                        "pczt",
                        chrono::Utc::now().timestamp(),
                    )?;
                    let res = PcztBroadcastResult {
                        txid,
                        raw_tx_bytes: raw_len,
                        dry_run: false,
                        broadcasted: true,
                        stored_in_wallet: Some(opened.entry.name),
                        inspection,
                    };
                    let human = format!(
                        "Broadcasted ZIP-374 PCZT transaction {} ({} bytes)",
                        res.txid, res.raw_tx_bytes
                    );
                    emit_output_with_meta(json, &res, Some(meta_from_lwd(&lwd_meta)), &human);
                } else {
                    let target_net = network.unwrap_or(WalletNetwork::Main);
                    let transport =
                        NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir)
                            .await?;
                    let endpoints = resolve_endpoints_for_network(
                        &data_dir,
                        cli.lwd.as_deref(),
                        &cli.lwd_fallbacks,
                        &[],
                        target_net,
                    )?;
                    let backend_mode = resolve_effective_backend(&data_dir, cli.backend, None)?;
                    let (mut client, _, lwd_meta) = connect_verified_backend_with_fallback(
                        &endpoints,
                        target_net,
                        0,
                        &transport,
                        backend_mode,
                    )
                    .await?;
                    let (txid, raw_tx) = extract_pczt_transaction(pczt)?;
                    let raw_len = raw_tx.len();
                    broadcast_raw_tx(&mut client, raw_tx).await?;
                    let res = PcztBroadcastResult {
                        txid,
                        raw_tx_bytes: raw_len,
                        dry_run: false,
                        broadcasted: true,
                        stored_in_wallet: None,
                        inspection,
                    };
                    let human = format!(
                        "Broadcasted ZIP-374 PCZT transaction {} ({} bytes)",
                        res.txid, res.raw_tx_bytes
                    );
                    emit_output_with_meta(json, &res, Some(meta_from_lwd(&lwd_meta)), &human);
                }
            }
        },
        Command::Swap { command } => match command {
            SwapCommand::Providers => {
                let providers = list_swap_providers();
                let global_cfg = GlobalConfig::load(&data_dir)?;
                let default_provider = global_cfg
                    .swap_provider()
                    .unwrap_or(SwapProviderKind::NearIntents);
                let payload = serde_json::json!({
                    "default_provider": default_provider,
                    "providers": providers,
                });
                let human = providers
                    .iter()
                    .map(|p| {
                        let marker = if p.id == default_provider.as_str() {
                            " [default]"
                        } else {
                            ""
                        };
                        format!(
                            "{}{marker}: {} (privacy: {}, auth_required: {}, endpoint: {})",
                            p.id,
                            p.wire_provider_name,
                            p.privacy_model,
                            p.requires_session_auth,
                            p.default_endpoint
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                emit_output(json, &payload, &human);
            }
            SwapCommand::SessionStatus { api } => {
                if api.session_token_stdin && cli.password_stdin {
                    return Err(ZecliError::Usage(
                        "cannot combine --session-token-stdin with --password-stdin".into(),
                    ));
                }
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
                let stdin = std::io::stdin();
                let mut locked = stdin.lock();
                let creds = resolve_confidential_session_credentials(
                    api.session_token_file.as_deref(),
                    api.session_token_stdin,
                    Some(&mut locked),
                )?
                .ok_or_else(|| {
                    ZecliError::Auth(format!(
                        "confidential session credentials required; pass --session-token-file, --session-token-stdin, or set {ENV_CONFIDENTIAL_SESSION_TOKEN}"
                    ))
                })?;
                let conf_url = api
                    .confidential_url
                    .as_deref()
                    .or(api.provider_url.as_deref());
                let client =
                    ConfidentialIntentsClient::with_transport(conf_url, &transport, creds)?;
                let status = client.verify_session().await?;
                let human = format!(
                    "Confidential Intents session active: {} (shard: {}, session: {:?}, expires: {:?})",
                    status.active, status.shard, status.session_id, status.expires_at
                );
                emit_output_with_meta(json, &status, meta_from_transport(&transport), &human);
            }
            SwapCommand::Tokens { chain, symbol, api } => {
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
                let provider =
                    resolve_swap_provider_for_cli(&data_dir, &api, &transport, cli.password_stdin)?;
                let mut tokens = provider.list_tokens().await?;
                if let Some(ref c) = chain {
                    tokens.retain(|t| t.blockchain.eq_ignore_ascii_case(c));
                }
                if let Some(ref s) = symbol {
                    tokens.retain(|t| t.symbol.eq_ignore_ascii_case(s));
                }
                let human = tokens
                    .iter()
                    .map(|t| {
                        format!(
                            "{}:{} ({}) [decimals={}]",
                            t.blockchain, t.symbol, t.asset_id, t.decimals
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                emit_output_with_meta(json, &tokens, meta_from_transport(&transport), &human);
            }
            SwapCommand::Quote {
                to_asset,
                to,
                from_asset,
                refund_to,
                amount_in,
                amount_zec,
                amount_out,
                slippage_bps,
                transparent_refund,
                api,
            } => {
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
                if let Some(from_asset_spec) = from_asset {
                    let refund_addr = refund_to.ok_or_else(|| {
                        ZecliError::Usage(
                            "inbound swap quote (--from-asset) requires --refund-to <external-address>".into(),
                        )
                    })?;
                    let res = run_inbound_swap_flow(
                        &data_dir,
                        cli.wallet.as_deref(),
                        &transport,
                        &cred_store,
                        &cred_inputs,
                        InboundSwapFlowParams {
                            from_asset: from_asset_spec,
                            refund_to: refund_addr,
                            amount_in,
                            amount_zec,
                            slippage_bps,
                            min_expiry_secs: 180,
                            dry_run: true,
                            wait: false,
                            wait_timeout_secs: 0,
                            api,
                        },
                    )
                    .await?;
                    let human = format!(
                        "Inbound swap quote ({})\nOrigin: {} ({} atomic)\nExpected shielded ZEC: {} ZEC\nReceiving address: {}\nDeadline: {}",
                        res.provider,
                        res.origin_asset,
                        res.amount_in_atomic,
                        res.expected_amount_out_zec,
                        res.receiving_address,
                        res.deadline_iso
                    );
                    emit_output_with_meta(json, &res, meta_from_transport(&transport), &human);
                } else {
                    let to_asset_spec = to_asset.ok_or_else(|| {
                        ZecliError::Usage(
                            "specify --to-asset (outbound) or --from-asset (inbound)".into(),
                        )
                    })?;
                    let dest_addr = to.ok_or_else(|| {
                        ZecliError::Usage(
                            "outbound swap quote (--to-asset) requires --to <destination-address>"
                                .into(),
                        )
                    })?;
                    let (res, lwd_meta) = run_swap_flow(
                        &data_dir,
                        cli.wallet.as_deref(),
                        cli.lwd.as_deref(),
                        &cli.lwd_fallbacks,
                        cli.backend,
                        &transport,
                        &cred_store,
                        &cred_inputs,
                        SwapFlowParams {
                            to_asset: to_asset_spec,
                            to: dest_addr,
                            amount_zec,
                            amount_out,
                            max_zec: None,
                            slippage_bps,
                            min_expiry_secs: 180,
                            dry_run: true,
                            wait: false,
                            wait_timeout_secs: 0,
                            transparent_refund,
                            api,
                        },
                    )
                    .await?;
                    let human = format!(
                        "Swap quote ({})\nZEC input: {} ZEC\nDestination: {} -> {}\nExpected out (atomic): {}\nDeadline: {}",
                        res.provider,
                        res.amount_in_zec,
                        res.destination_asset,
                        res.destination_address,
                        res.expected_amount_out_atomic,
                        res.deadline_iso
                    );
                    emit_output_with_meta(json, &res, Some(meta_from_lwd(&lwd_meta)), &human);
                }
            }
            SwapCommand::Receive {
                from_asset,
                refund_to,
                amount_in,
                amount_zec,
                slippage_bps,
                min_expiry_secs,
                dry_run,
                wait,
                wait_timeout_secs,
                api,
            } => {
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
                let res = run_inbound_swap_flow(
                    &data_dir,
                    cli.wallet.as_deref(),
                    &transport,
                    &cred_store,
                    &cred_inputs,
                    InboundSwapFlowParams {
                        from_asset,
                        refund_to,
                        amount_in,
                        amount_zec,
                        slippage_bps,
                        min_expiry_secs,
                        dry_run,
                        wait,
                        wait_timeout_secs,
                        api,
                    },
                )
                .await?;
                let human = format!(
                    "Inbound swap ({}) status: {}\nOrigin: {} ({} atomic)\nDeposit address: {:?}\nReceiving shielded ZEC address: {}\nExpected ZEC out: {} ZEC\nDeadline: {}",
                    res.provider,
                    res.status,
                    res.origin_asset,
                    res.amount_in_atomic,
                    res.deposit_address,
                    res.receiving_address,
                    res.expected_amount_out_zec,
                    res.deadline_iso
                );
                emit_output_with_meta(json, &res, meta_from_transport(&transport), &human);
            }
            SwapCommand::Send {
                to_asset,
                to,
                amount_zec,
                amount_out,
                max_zec,
                slippage_bps,
                min_expiry_secs,
                dry_run,
                wait,
                wait_timeout_secs,
                transparent_refund,
                api,
            } => {
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
                let (res, lwd_meta) = run_swap_flow(
                    &data_dir,
                    cli.wallet.as_deref(),
                    cli.lwd.as_deref(),
                    &cli.lwd_fallbacks,
                    cli.backend,
                    &transport,
                    &cred_store,
                    &cred_inputs,
                    SwapFlowParams {
                        to_asset,
                        to,
                        amount_zec,
                        amount_out,
                        max_zec,
                        slippage_bps,
                        min_expiry_secs,
                        dry_run,
                        wait,
                        wait_timeout_secs,
                        transparent_refund,
                        api,
                    },
                )
                .await?;
                let human = format!(
                    "Swap ({}) status: {}\nZEC input: {} ZEC\nDeposit address: {:?}\nTxid: {:?}",
                    res.provider, res.status, res.amount_in_zec, res.deposit_address, res.txid
                );
                emit_output_with_meta(json, &res, Some(meta_from_lwd(&lwd_meta)), &human);
            }
            SwapCommand::Status {
                deposit_address,
                api,
            } => {
                let transport =
                    NetworkTransport::from_cli(cli.proxy.as_deref(), cli.tor, &data_dir).await?;
                let provider =
                    resolve_swap_provider_for_cli(&data_dir, &api, &transport, cli.password_stdin)?;
                let st = provider.get_status(&deposit_address).await?;
                let human = format!(
                    "Deposit address: {}\nStatus: {}\nDestination tx: {:?}",
                    st.deposit_address, st.status, st.destination_tx_hash
                );
                emit_output_with_meta(json, &st, meta_from_transport(&transport), &human);
            }
        },
    }

    Ok(())
}

struct SwapFlowParams {
    to_asset: String,
    to: String,
    amount_zec: Option<String>,
    amount_out: Option<String>,
    max_zec: Option<String>,
    slippage_bps: u32,
    min_expiry_secs: u64,
    dry_run: bool,
    wait: bool,
    wait_timeout_secs: u64,
    transparent_refund: bool,
    api: cli::NearIntentsCommonArgs,
}

#[allow(clippy::too_many_arguments)]
async fn run_swap_flow(
    data_dir: &Path,
    wallet_name: Option<&str>,
    lwd_override: Option<&str>,
    lwd_fallbacks: &[String],
    cli_backend: Option<BackendMode>,
    transport: &NetworkTransport,
    cred_store: &dyn secret::keychain::CredentialStore,
    cred_inputs: &CredentialInputs,
    params: SwapFlowParams,
) -> Result<(OutboundSwapResult, ConnectedLwdMeta)> {
    let mut opened = open_wallet(
        data_dir,
        wallet_name,
        LockKind::Exclusive,
        cred_store,
        cred_inputs,
    )?;
    opened.ensure_spending_capable("execute outbound swaps")?;
    let refund_address = if params.transparent_refund {
        derive_ephemeral_transparent_address(&mut opened.db)?
    } else {
        derive_new_shielded_address(&mut opened.db)?
    };
    let provider = resolve_swap_provider_for_cli(
        data_dir,
        &params.api,
        transport,
        cred_inputs.password_stdin,
    )?;
    let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
    let wallet_eps = opened.entry.configured_lwd_endpoints();
    let endpoints = resolve_endpoints_for_network(
        data_dir,
        lwd_override,
        lwd_fallbacks,
        &wallet_eps,
        opened.entry.network,
    )?;
    let local_tip = opened
        .db
        .chain_height()
        .map_err(|e| ZecliError::Storage(format!("failed to read local chain height: {e}")))?
        .map(u32::from)
        .unwrap_or(0);
    let backend_mode = resolve_effective_backend(data_dir, cli_backend, opened.entry.backend)?;
    let (mut lwd, _, lwd_meta) = connect_verified_backend_with_fallback(
        &endpoints,
        opened.entry.network,
        local_tip,
        transport,
        backend_mode,
    )
    .await?;
    let tip = validate_wire_height(lwd.get_latest_block().await?.height)?;

    let input = OutboundSwapInput {
        wallet_name: opened.entry.name.clone(),
        network: opened.entry.network,
        allow_non_mainnet_mock: provider.is_custom_mock_url(),
        to_asset: params.to_asset,
        destination_address: params.to,
        amount_zec: params.amount_zec,
        amount_out: params.amount_out,
        max_zec: params.max_zec,
        slippage_bps: params.slippage_bps,
        min_expiry_secs: params.min_expiry_secs,
        dry_run: params.dry_run,
        wait: params.wait,
        wait_timeout_secs: params.wait_timeout_secs,
        poll_interval: Duration::from_secs(5),
        refund_address,
    };
    let mnemonic = zeroize::Zeroizing::new(
        opened
            .secrets
            .spending_mnemonic(&opened.entry.name)?
            .to_string(),
    );
    let result = execute_outbound_swap(
        provider.as_ref(),
        &mut lwd,
        &conn,
        &input,
        bal.spendable_zat,
        u64::from(tip),
        bal.synced_height
            .unwrap_or_else(|| opened.secrets.birthday_height()),
        |dep_addr, amt_zat, exp_h| {
            build_and_sign_orchard_transaction(
                &mut opened.db,
                &mnemonic,
                dep_addr,
                amt_zat,
                None,
                exp_h,
                ZIP317_MIN_FEE_ZATOSHIS,
            )
        },
    )
    .await?;
    Ok((result, lwd_meta))
}

struct InboundSwapFlowParams {
    from_asset: String,
    refund_to: String,
    amount_in: Option<String>,
    amount_zec: Option<String>,
    slippage_bps: u32,
    min_expiry_secs: u64,
    dry_run: bool,
    wait: bool,
    wait_timeout_secs: u64,
    api: cli::NearIntentsCommonArgs,
}

async fn run_inbound_swap_flow(
    data_dir: &Path,
    wallet_name: Option<&str>,
    transport: &NetworkTransport,
    cred_store: &dyn secret::keychain::CredentialStore,
    cred_inputs: &CredentialInputs,
    params: InboundSwapFlowParams,
) -> Result<InboundSwapResult> {
    let mut opened = open_wallet(
        data_dir,
        wallet_name,
        LockKind::Exclusive,
        cred_store,
        cred_inputs,
    )?;
    // Derive a fresh diversified shielded receiving address for every inbound swap (works on
    // both standard and watch-only UFVK wallets with zero spending authority required).
    let receiving_address = derive_new_shielded_address(&mut opened.db)?;
    let provider = resolve_swap_provider_for_cli(
        data_dir,
        &params.api,
        transport,
        cred_inputs.password_stdin,
    )?;
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;

    let input = InboundSwapInput {
        wallet_name: opened.entry.name.clone(),
        network: opened.entry.network,
        allow_non_mainnet_mock: provider.is_custom_mock_url(),
        from_asset: params.from_asset,
        refund_address: params.refund_to,
        amount_in: params.amount_in,
        amount_zec: params.amount_zec,
        slippage_bps: params.slippage_bps,
        min_expiry_secs: params.min_expiry_secs,
        dry_run: params.dry_run,
        wait: params.wait,
        wait_timeout_secs: params.wait_timeout_secs,
        poll_interval: Duration::from_secs(5),
        receiving_address,
    };
    execute_inbound_swap(provider.as_ref(), &conn, &input).await
}
