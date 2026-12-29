use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::storage::db::ZecliWalletDb;
use serde::Serialize;
use zcash_address::unified::{self, Container};
use zcash_address::{ConversionError, ToAddress, TryFromAddress, ZcashAddress};
use zcash_client_backend::data_api::{Account, WalletRead, WalletWrite};
use zcash_keys::keys::{ReceiverRequirement, UnifiedAddressRequest, UnifiedFullViewingKey};
use zcash_protocol::consensus::NetworkType;

#[derive(Debug, Clone, Serialize)]
pub struct ParsedAddress {
    pub raw: String,
    pub network: String,
    pub kind: String,
    pub receivers: Vec<String>,
    pub supports_memo: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletAddressOutput {
    pub wallet: String,
    pub network: WalletNetwork,
    pub kind: String,
    pub address: String,
}

/// Inspect any Zcash address offline and enumerate its network, kind, and receivers.
pub fn parse_address(raw: &str) -> Result<ParsedAddress> {
    struct Detailed(ParsedAddress);

    impl TryFromAddress for Detailed {
        type Error = &'static str;

        fn try_from_sprout(
            net: NetworkType,
            _data: [u8; 64],
        ) -> std::result::Result<Self, ConversionError<Self::Error>> {
            Ok(Detailed(ParsedAddress {
                raw: String::new(),
                network: net_name(net).to_string(),
                kind: "sprout".into(),
                receivers: vec!["sprout".into()],
                supports_memo: true,
            }))
        }

        fn try_from_sapling(
            net: NetworkType,
            _data: [u8; 43],
        ) -> std::result::Result<Self, ConversionError<Self::Error>> {
            Ok(Detailed(ParsedAddress {
                raw: String::new(),
                network: net_name(net).to_string(),
                kind: "sapling".into(),
                receivers: vec!["sapling".into()],
                supports_memo: true,
            }))
        }

        fn try_from_unified(
            net: NetworkType,
            data: unified::Address,
        ) -> std::result::Result<Self, ConversionError<Self::Error>> {
            let mut receivers = Vec::new();
            let mut supports_memo = false;
            for item in data.items() {
                match item {
                    unified::Receiver::Orchard(_) => {
                        receivers.push("orchard".into());
                        supports_memo = true;
                    }
                    unified::Receiver::Sapling(_) => {
                        receivers.push("sapling".into());
                        supports_memo = true;
                    }
                    unified::Receiver::P2pkh(_) => receivers.push("p2pkh".into()),
                    unified::Receiver::P2sh(_) => receivers.push("p2sh".into()),
                    unified::Receiver::PqP2sh(_) => receivers.push("pq_p2sh".into()),
                    unified::Receiver::Unknown { typecode, .. } => {
                        receivers.push(format!("unknown({typecode})"));
                    }
                }
            }
            Ok(Detailed(ParsedAddress {
                raw: String::new(),
                network: net_name(net).to_string(),
                kind: "unified".into(),
                receivers,
                supports_memo,
            }))
        }

        fn try_from_transparent_p2pkh(
            net: NetworkType,
            _data: [u8; 20],
        ) -> std::result::Result<Self, ConversionError<Self::Error>> {
            Ok(Detailed(ParsedAddress {
                raw: String::new(),
                network: net_name(net).to_string(),
                kind: "transparent_p2pkh".into(),
                receivers: vec!["p2pkh".into()],
                supports_memo: false,
            }))
        }

        fn try_from_transparent_p2sh(
            net: NetworkType,
            _data: [u8; 20],
        ) -> std::result::Result<Self, ConversionError<Self::Error>> {
            Ok(Detailed(ParsedAddress {
                raw: String::new(),
                network: net_name(net).to_string(),
                kind: "transparent_p2sh".into(),
                receivers: vec!["p2sh".into()],
                supports_memo: false,
            }))
        }

        fn try_from_tex(
            net: NetworkType,
            _data: [u8; 20],
        ) -> std::result::Result<Self, ConversionError<Self::Error>> {
            Ok(Detailed(ParsedAddress {
                raw: String::new(),
                network: net_name(net).to_string(),
                kind: "tex".into(),
                receivers: vec!["tex".into()],
                supports_memo: false,
            }))
        }
    }

    let zaddr = ZcashAddress::try_from_encoded(raw.trim())
        .map_err(|e| ZecliError::Usage(format!("invalid Zcash address '{raw}': {e}")))?;
    let mut detailed: Detailed = zaddr
        .convert()
        .map_err(|e| ZecliError::Usage(format!("unsupported Zcash address '{raw}': {e}")))?;
    detailed.0.raw = raw.trim().to_string();
    Ok(detailed.0)
}

fn net_name(net: NetworkType) -> &'static str {
    match net {
        NetworkType::Main => "main",
        NetworkType::Test => "test",
        NetworkType::Regtest => "regtest",
    }
}

pub fn primary_account_id(wdb: &ZecliWalletDb) -> Result<zcash_client_sqlite::AccountUuid> {
    let ids = wdb
        .get_account_ids()
        .map_err(|e| ZecliError::Storage(format!("failed to list wallet accounts: {e}")))?;
    ids.into_iter()
        .next()
        .ok_or_else(|| ZecliError::Storage("wallet database contains no account".into()))
}

/// Strict shielded-only Unified Address request (Orchard/Ironwood receiver only: zero transparent or Sapling receivers).
/// On NU6.3+ (Ironwood), Orchard receivers inside Unified Addresses route directly into the Ironwood shielded pool.
pub fn shielded_only_ua_request() -> UnifiedAddressRequest {
    UnifiedAddressRequest::unsafe_custom(
        ReceiverRequirement::Require,
        ReceiverRequirement::Omit,
        ReceiverRequirement::Omit,
    )
}

/// Build a shielded-only Unified Address request matching the receivers available in `ufvk`
/// (prefers Orchard/Ironwood; falls back to Sapling-only for Sapling-only watch-only UFVKs).
pub fn shielded_ua_request_for_ufvk(ufvk: &UnifiedFullViewingKey) -> Result<UnifiedAddressRequest> {
    if ufvk.orchard().is_some() {
        Ok(shielded_only_ua_request())
    } else if ufvk.sapling().is_some() {
        Ok(UnifiedAddressRequest::unsafe_custom(
            ReceiverRequirement::Omit,
            ReceiverRequirement::Require,
            ReceiverRequirement::Omit,
        ))
    } else {
        Err(ZecliError::Usage(
            "UFVK contains no shielded receiver (Orchard or Sapling required)".into(),
        ))
    }
}

/// Return the encoded Unified Full Viewing Key (UFVK) for the wallet's primary account.
pub fn get_account_ufvk(wdb: &ZecliWalletDb) -> Result<String> {
    let acct_id = primary_account_id(wdb)?;
    let acct = wdb
        .get_account(acct_id)
        .map_err(|e| ZecliError::Storage(format!("failed to load account: {e}")))?
        .ok_or_else(|| ZecliError::Storage("account not found".into()))?;
    let ufvk = acct
        .ufvk()
        .ok_or_else(|| ZecliError::Storage("account is missing UFVK".into()))?;
    ufvk.encode(wdb.params())
        .map_err(|e| ZecliError::Storage(format!("failed to encode UFVK: {e}")))
}

/// Return the wallet's default shielded-only unified receiving address (Ironwood/Orchard receiver only, zero transparent receiver).
pub fn get_default_shielded_address(wdb: &ZecliWalletDb) -> Result<String> {
    let acct_id = primary_account_id(wdb)?;
    let acct = wdb
        .get_account(acct_id)
        .map_err(|e| ZecliError::Storage(format!("failed to load account: {e}")))?
        .ok_or_else(|| ZecliError::Storage("account not found".into()))?;
    let ufvk = acct
        .ufvk()
        .ok_or_else(|| ZecliError::Storage("account is missing UFVK".into()))?;
    let req = shielded_ua_request_for_ufvk(ufvk)?;
    let (ua, _) = ufvk.default_address(req).map_err(|e| {
        ZecliError::Storage(format!(
            "failed to derive shielded-only default address: {e}"
        ))
    })?;
    Ok(ua.encode(wdb.params()))
}

/// Derive a fresh diversified shielded-only unified address (Ironwood/Orchard receiver only).
pub fn derive_new_shielded_address(wdb: &mut ZecliWalletDb) -> Result<String> {
    let acct_id = primary_account_id(wdb)?;
    let req = {
        let acct = wdb
            .get_account(acct_id)
            .map_err(|e| ZecliError::Storage(format!("failed to load account: {e}")))?
            .ok_or_else(|| ZecliError::Storage("account not found".into()))?;
        let ufvk = acct
            .ufvk()
            .ok_or_else(|| ZecliError::Storage("account is missing UFVK".into()))?;
        shielded_ua_request_for_ufvk(ufvk)?
    };
    let (addr, _idx) = wdb
        .get_next_available_address(acct_id, req)
        .map_err(|e| ZecliError::Storage(format!("failed to derive shielded address: {e}")))?
        .ok_or_else(|| ZecliError::Storage("account not found when deriving address".into()))?;
    Ok(addr.encode(wdb.params()))
}

fn encode_transparent_address(
    params: &crate::storage::db::NetworkParams,
    taddr: zcash_transparent::address::TransparentAddress,
) -> String {
    let net = zcash_protocol::consensus::Parameters::network_type(params);
    let zaddr = match taddr {
        zcash_transparent::address::TransparentAddress::PublicKeyHash(h) => {
            ZcashAddress::from_transparent_p2pkh(net, h)
        }
        zcash_transparent::address::TransparentAddress::ScriptHash(h) => {
            ZcashAddress::from_transparent_p2sh(net, h)
        }
    };
    zaddr.encode()
}

/// Return the wallet's default transparent P2PKH address.
pub fn get_transparent_address(wdb: &ZecliWalletDb) -> Result<String> {
    let acct_id = primary_account_id(wdb)?;
    let acct = wdb
        .get_account(acct_id)
        .map_err(|e| ZecliError::Storage(format!("failed to load account: {e}")))?
        .ok_or_else(|| ZecliError::Storage("account not found".into()))?;
    let ufvk = acct
        .ufvk()
        .ok_or_else(|| ZecliError::Storage("account is missing UFVK".into()))?;
    let (ua, _) = ufvk
        .default_address(UnifiedAddressRequest::ALLOW_ALL)
        .map_err(|e| {
            ZecliError::Storage(format!(
                "failed to derive default transparent receiver: {e}"
            ))
        })?;
    let taddr = ua
        .transparent()
        .and_then(|tr| tr.legacy())
        .ok_or_else(|| ZecliError::Storage("account has no legacy transparent receiver".into()))?;
    Ok(encode_transparent_address(wdb.params(), *taddr))
}

/// Derive a fresh isolated ephemeral transparent address (for swap refunds when --transparent-refund is used).
pub fn derive_ephemeral_transparent_address(wdb: &mut ZecliWalletDb) -> Result<String> {
    let acct_id = primary_account_id(wdb)?;
    let reserved = wdb
        .reserve_next_n_ephemeral_addresses(
            acct_id,
            1,
            zcash_client_backend::data_api::TransactionExpiry::NEVER,
        )
        .map_err(|e| {
            ZecliError::Storage(format!(
                "failed to reserve ephemeral transparent address: {e}"
            ))
        })?;
    let (taddr, _meta) = reserved
        .into_iter()
        .next()
        .ok_or_else(|| ZecliError::Storage("no ephemeral transparent address returned".into()))?;
    Ok(encode_transparent_address(wdb.params(), taddr))
}
