use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::sanitize::sanitize_untrusted_text;
use crate::storage::db::NetworkParams;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use zcash_client_backend::proto::service::LightdInfo;
use zcash_protocol::consensus::{
    BlockHeight, BranchId, NetworkUpgrade, Parameters, default_tx_expiry_delta,
};

/// Explicit backend selection mode for Zcash chain access.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum BackendMode {
    /// Automatically classify and accept any verified compact-block gRPC backend (Zaino or lightwalletd).
    #[default]
    Auto,
    /// Require a Zaino (ZingoLabs) indexing backend over gRPC (rejects legacy zcashd/lightwalletd servers).
    Zaino,
    /// Expect a standard CompactTxStreamer gRPC endpoint (lightwalletd or compatible).
    Lightwalletd,
    /// Talk directly to a Zebra full node via JSON-RPC 2.0 (for probing, tree state, tx verification, and broadcast).
    Zebra,
}

impl BackendMode {
    pub fn as_str(self) -> &'static str {
        match self {
            BackendMode::Auto => "auto",
            BackendMode::Zaino => "zaino",
            BackendMode::Lightwalletd => "lightwalletd",
            BackendMode::Zebra => "zebra",
        }
    }

    pub fn supports_compact_block_sync(self) -> bool {
        !matches!(self, BackendMode::Zebra)
    }
}

/// Detected indexing/serving layer speaking to `zecli`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndexerKind {
    Zaino,
    Lightwalletd,
    ZebraRpc,
    UnknownGrpc,
}

impl IndexerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IndexerKind::Zaino => "zaino",
            IndexerKind::Lightwalletd => "lightwalletd",
            IndexerKind::ZebraRpc => "zebra-rpc",
            IndexerKind::UnknownGrpc => "unknown-grpc",
        }
    }
}

/// Detected backing Zcash consensus full node behind an indexer or RPC endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FullNodeKind {
    Zebra,
    Zcashd,
    Unknown,
}

impl FullNodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FullNodeKind::Zebra => "zebra",
            FullNodeKind::Zcashd => "zcashd",
            FullNodeKind::Unknown => "unknown",
        }
    }
}

/// Known Zcash network upgrades ordered chronologically from `zcash_protocol`.
pub const TRACKED_NETWORK_UPGRADES: &[NetworkUpgrade] = &[
    NetworkUpgrade::Overwinter,
    NetworkUpgrade::Sapling,
    NetworkUpgrade::Blossom,
    NetworkUpgrade::Heartwood,
    NetworkUpgrade::Canopy,
    NetworkUpgrade::Nu5,
    NetworkUpgrade::Nu6,
    NetworkUpgrade::Nu6_1,
    NetworkUpgrade::Nu6_2,
    NetworkUpgrade::Nu6_3,
    NetworkUpgrade::Nu7,
    NetworkUpgrade::Nu8,
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkUpgradeEntry {
    pub name: String,
    pub branch_id: String,
    pub activation_height: Option<u32>,
    pub default_tx_expiry_delta: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkUpgradeInfo {
    pub network: WalletNetwork,
    pub height: u32,
    pub active_branch_id: String,
    pub active_upgrade: String,
    pub default_tx_expiry_delta: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_upgrade: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_upgrade_height: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendCapabilities {
    pub compact_block_sync: bool,
    pub direct_tx_broadcast: bool,
    pub transparent_utxo_index: bool,
    pub pq_transparent_support: bool,
    pub pq_compact_support: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lightwallet_protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_next_upgrade: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_next_upgrade_height: Option<u64>,
}

/// Verified, sanitized identity and capability report for a connected Zcash backend.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendDescriptor {
    pub endpoint: String,
    pub indexer: IndexerKind,
    pub full_node: FullNodeKind,
    pub server_version: String,
    pub vendor: String,
    pub node_subversion: String,
    pub chain_name: String,
    pub consensus_branch_id: String,
    pub block_height: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_height: Option<u32>,
    pub syncing: bool,
    pub upgrade: NetworkUpgradeInfo,
    pub capabilities: BackendCapabilities,
}

pub fn branch_id_name(branch: BranchId) -> &'static str {
    match branch {
        BranchId::Sprout => "Sprout",
        BranchId::Overwinter => "Overwinter",
        BranchId::Sapling => "Sapling",
        BranchId::Blossom => "Blossom",
        BranchId::Heartwood => "Heartwood",
        BranchId::Canopy => "Canopy",
        BranchId::Nu5 => "NU5",
        BranchId::Nu6 => "NU6",
        BranchId::Nu6_1 => "NU6.1",
        BranchId::Nu6_2 => "NU6.2",
        BranchId::Nu6_3 => "NU6.3",
        BranchId::Nu7 => "NU7",
        BranchId::Nu8 => "NU8",
    }
}

pub fn branch_id_for_upgrade(nu: NetworkUpgrade) -> BranchId {
    match nu {
        NetworkUpgrade::Overwinter => BranchId::Overwinter,
        NetworkUpgrade::Sapling => BranchId::Sapling,
        NetworkUpgrade::Blossom => BranchId::Blossom,
        NetworkUpgrade::Heartwood => BranchId::Heartwood,
        NetworkUpgrade::Canopy => BranchId::Canopy,
        NetworkUpgrade::Nu5 => BranchId::Nu5,
        NetworkUpgrade::Nu6 => BranchId::Nu6,
        NetworkUpgrade::Nu6_1 => BranchId::Nu6_1,
        NetworkUpgrade::Nu6_2 => BranchId::Nu6_2,
        NetworkUpgrade::Nu6_3 => BranchId::Nu6_3,
        NetworkUpgrade::Nu7 => BranchId::Nu7,
        NetworkUpgrade::Nu8 => BranchId::Nu8,
    }
}

pub fn network_upgrade_name(nu: NetworkUpgrade) -> &'static str {
    branch_id_name(branch_id_for_upgrade(nu))
}

pub fn format_branch_id(branch: BranchId) -> String {
    format!("{:08x}", u32::from(branch))
}

/// Parse a consensus branch ID reported by lightwalletd, Zaino, or Zebra RPC.
/// Accepts 8 ASCII hex digits with an optional `0x` / `0X` prefix (case-insensitive),
/// rejecting raw control characters, whitespace, zero, and unknown branch IDs.
pub fn parse_consensus_branch_id(raw: &str) -> Result<(BranchId, String)> {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if stripped.len() != 8 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ZecliError::Network(format!(
            "backend reported invalid consensus_branch_id '{}'",
            sanitize_untrusted_text(raw)
        )));
    }
    let branch_val = u32::from_str_radix(stripped, 16)
        .map_err(|_| ZecliError::Network("backend reported non-hex consensus_branch_id".into()))?;
    if branch_val == 0 {
        return Err(ZecliError::Network(
            "backend reported zero consensus_branch_id".into(),
        ));
    }
    let branch = BranchId::try_from(branch_val).map_err(|_| {
        ZecliError::Network(format!(
            "backend reported unknown consensus_branch_id '{}'",
            sanitize_untrusted_text(raw)
        ))
    })?;
    Ok((branch, format_branch_id(branch)))
}

/// Inspect active and next scheduled network upgrades for `network` at `height` directly from
/// `zcash_protocol::consensus::Parameters`.
pub fn network_upgrade_info(network: WalletNetwork, height: u32) -> NetworkUpgradeInfo {
    let params = NetworkParams::from(network);
    let block_height = BlockHeight::from_u32(height);
    let active_branch = BranchId::for_height(&params, block_height);
    let mut next_upgrade = None;
    let mut next_upgrade_height = None;

    for &nu in TRACKED_NETWORK_UPGRADES {
        if let Some(act) = params.activation_height(nu) {
            let act_u32 = u32::from(act);
            if act_u32 > height {
                next_upgrade = Some(network_upgrade_name(nu).to_string());
                next_upgrade_height = Some(act_u32);
                break;
            }
        }
    }

    NetworkUpgradeInfo {
        network,
        height,
        active_branch_id: format_branch_id(active_branch),
        active_upgrade: branch_id_name(active_branch).to_string(),
        default_tx_expiry_delta: default_tx_expiry_delta(active_branch),
        next_upgrade,
        next_upgrade_height,
    }
}

/// Return the full ordered schedule of Zcash network upgrades known to `librustzcash` for `network`.
pub fn network_upgrade_schedule(network: WalletNetwork) -> Vec<NetworkUpgradeEntry> {
    let params = NetworkParams::from(network);
    TRACKED_NETWORK_UPGRADES
        .iter()
        .map(|&nu| {
            let branch = branch_id_for_upgrade(nu);
            NetworkUpgradeEntry {
                name: branch_id_name(branch).to_string(),
                branch_id: format_branch_id(branch),
                activation_height: params.activation_height(nu).map(u32::from),
                default_tx_expiry_delta: default_tx_expiry_delta(branch),
            }
        })
        .collect()
}

/// Classify a verified `LightdInfo` payload into a sanitized `BackendDescriptor` without assuming
/// legacy `zcashd` / `lightwalletd` metadata.
pub fn classify_lightd_info(
    endpoint: &str,
    info: &LightdInfo,
    network: WalletNetwork,
    observed_tip: u32,
) -> Result<BackendDescriptor> {
    let (_, canonical_branch) = parse_consensus_branch_id(&info.consensus_branch_id)?;

    let vendor_clean = sanitize_untrusted_text(&info.vendor);
    let version_clean = sanitize_untrusted_text(&info.version);
    let subver_clean = sanitize_untrusted_text(&info.zcashd_subversion);
    let build_clean = sanitize_untrusted_text(&info.zcashd_build);
    let branch_clean = sanitize_untrusted_text(&info.branch);
    let chain_clean = sanitize_untrusted_text(&info.chain_name);

    let vendor_lower = vendor_clean.to_ascii_lowercase();
    let version_lower = version_clean.to_ascii_lowercase();
    let subver_lower = subver_clean.to_ascii_lowercase();
    let build_lower = build_clean.to_ascii_lowercase();
    let branch_lower = branch_clean.to_ascii_lowercase();

    let full_node = if subver_lower.contains("zebra")
        || build_lower.contains("zebra")
        || vendor_lower.contains("zebra")
    {
        FullNodeKind::Zebra
    } else if subver_lower.contains("magicbean") || build_lower.contains("zcash") {
        FullNodeKind::Zcashd
    } else {
        FullNodeKind::Unknown
    };

    let indexer = if vendor_lower.contains("zaino")
        || vendor_lower.contains("zingo")
        || version_lower.contains("zaino")
        || branch_lower.contains("zaino")
    {
        IndexerKind::Zaino
    } else if vendor_lower.contains("lightwallet")
        || vendor_lower.contains("ecc")
        || full_node == FullNodeKind::Zcashd
    {
        IndexerKind::Lightwalletd
    } else {
        IndexerKind::UnknownGrpc
    };

    let height = if observed_tip > 0 {
        observed_tip
    } else {
        u32::try_from(info.block_height).unwrap_or(0)
    };
    let estimated_height = if info.estimated_height > 0 {
        u32::try_from(info.estimated_height).ok()
    } else {
        None
    };
    let syncing = estimated_height.is_some_and(|est| est > height.saturating_add(10));

    let protocol_ver = sanitize_untrusted_text(&info.lightwallet_protocol_version);
    let next_upgrade_raw = sanitize_untrusted_text(&info.upgrade_name);

    Ok(BackendDescriptor {
        endpoint: endpoint.to_string(),
        indexer,
        full_node,
        server_version: version_clean,
        vendor: vendor_clean,
        node_subversion: subver_clean,
        chain_name: chain_clean,
        consensus_branch_id: canonical_branch,
        block_height: height,
        estimated_height,
        syncing,
        upgrade: network_upgrade_info(network, height),
        capabilities: BackendCapabilities {
            compact_block_sync: true,
            direct_tx_broadcast: true,
            transparent_utxo_index: info.taddr_support,
            pq_transparent_support: info.pq_transparent_support,
            pq_compact_support: info.pq_compact_support,
            lightwallet_protocol_version: (!protocol_ver.is_empty()).then_some(protocol_ver),
            reported_next_upgrade: (!next_upgrade_raw.is_empty()).then_some(next_upgrade_raw),
            reported_next_upgrade_height: (info.upgrade_height > 0).then_some(info.upgrade_height),
        },
    })
}

/// Enforce an operator's explicit `BackendMode` requirement against a verified `BackendDescriptor`.
pub fn enforce_backend_mode(mode: BackendMode, desc: &BackendDescriptor) -> Result<()> {
    match mode {
        BackendMode::Auto => {
            if !desc.capabilities.compact_block_sync {
                return Err(ZecliError::Network(format!(
                    "backend '{}' ({}) does not support compact-block sync",
                    desc.endpoint,
                    desc.indexer.as_str()
                )));
            }
            Ok(())
        }
        BackendMode::Zaino => {
            if desc.indexer != IndexerKind::Zaino {
                return Err(ZecliError::Network(format!(
                    "endpoint '{}' reported indexer '{}' (vendor '{}', node '{}'), but --backend zaino requires a verified Zaino endpoint",
                    desc.endpoint,
                    desc.indexer.as_str(),
                    desc.vendor,
                    desc.full_node.as_str()
                )));
            }
            Ok(())
        }
        BackendMode::Lightwalletd => {
            if !desc.capabilities.compact_block_sync {
                return Err(ZecliError::Network(format!(
                    "endpoint '{}' ({}) does not implement CompactTxStreamer gRPC",
                    desc.endpoint,
                    desc.indexer.as_str()
                )));
            }
            Ok(())
        }
        BackendMode::Zebra => {
            if desc.full_node != FullNodeKind::Zebra && desc.indexer != IndexerKind::ZebraRpc {
                return Err(ZecliError::Network(format!(
                    "endpoint '{}' reported full node '{}' ({}), but --backend zebra requires a Zebra node",
                    desc.endpoint,
                    desc.full_node.as_str(),
                    desc.node_subversion
                )));
            }
            if desc.full_node == FullNodeKind::Zcashd {
                return Err(ZecliError::Network(format!(
                    "endpoint '{}' reported legacy zcashd ('{}'), which is rejected under --backend zebra",
                    desc.endpoint, desc.node_subversion
                )));
            }
            Ok(())
        }
    }
}
