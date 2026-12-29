use crate::error::ZecliError;
use crate::sanitize::sanitize_untrusted_text;
use serde::Serialize;

pub const SCHEMA_VERSION: &str = "1";
pub const ZATOSHIS_PER_ZEC: u64 = 100_000_000;

#[derive(Debug, Clone, Default, Serialize)]
pub struct JsonMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lwd_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lwd_fallback_used: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_indexer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_node: Option<String>,
}

impl JsonMeta {
    pub fn is_empty(&self) -> bool {
        self.lwd_endpoint.is_none()
            && self.lwd_fallback_used.is_none()
            && self.transport.is_none()
            && self.backend_indexer.is_none()
            && self.backend_node.is_none()
    }
}

#[derive(Debug, Serialize)]
pub struct JsonSuccessEnvelope<T: Serialize> {
    pub schema_version: &'static str,
    pub ok: bool,
    pub data: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<JsonMeta>,
}

#[derive(Debug, Serialize)]
pub struct JsonErrorBody {
    pub code: &'static str,
    pub exit_code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempted: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct JsonErrorEnvelope {
    pub schema_version: &'static str,
    pub ok: bool,
    pub error: JsonErrorBody,
}

pub fn render_json_success<T: Serialize>(data: T) -> String {
    render_json_success_with_meta(data, None)
}

pub fn render_json_success_with_meta<T: Serialize>(data: T, meta: Option<JsonMeta>) -> String {
    let meta = meta.filter(|m| !m.is_empty());
    let envelope = JsonSuccessEnvelope {
        schema_version: SCHEMA_VERSION,
        ok: true,
        data,
        meta,
    };
    serde_json::to_string(&envelope).unwrap_or_else(|e| {
        format!(
            "{{\"schema_version\":\"{SCHEMA_VERSION}\",\"ok\":false,\"error\":{{\"code\":\"SERIALIZATION_ERROR\",\"exit_code\":2,\"message\":\"{}\"}}}}",
            sanitize_untrusted_text(&e.to_string())
        )
    })
}

pub fn render_json_error(err: &ZecliError) -> String {
    let (rule, limit, attempted) = match err {
        ZecliError::Policy {
            rule,
            limit,
            attempted,
        } => (
            Some(sanitize_untrusted_text(rule)),
            Some(sanitize_untrusted_text(limit)),
            Some(sanitize_untrusted_text(attempted)),
        ),
        _ => (None, None, None),
    };

    let envelope = JsonErrorEnvelope {
        schema_version: SCHEMA_VERSION,
        ok: false,
        error: JsonErrorBody {
            code: err.error_code(),
            exit_code: err.exit_code().as_i32(),
            message: sanitize_untrusted_text(&err.to_string()),
            rule,
            limit,
            attempted,
        },
    };
    serde_json::to_string(&envelope).expect("error envelope serialization is infallible")
}

/// Format an integer zatoshi amount as a fixed 8-decimal ZEC string without floats.
pub fn format_zatoshis(zatoshis: u64) -> String {
    let whole = zatoshis / ZATOSHIS_PER_ZEC;
    let frac = zatoshis % ZATOSHIS_PER_ZEC;
    format!("{whole}.{frac:08}")
}

/// Parse a decimal ZEC string into exact integer zatoshis without floating point math.
pub fn parse_zec_to_zatoshis(input: &str) -> crate::error::Result<u64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ZecliError::Usage("amount cannot be empty".into()));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err(ZecliError::Usage(format!(
            "amount must be an unsigned positive decimal ZEC value: '{trimmed}'"
        )));
    }

    let mut parts = trimmed.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(ZecliError::Usage(format!(
            "invalid ZEC amount '{trimmed}': multiple decimal points"
        )));
    }

    if whole_str.is_empty() && frac_str.is_none_or(str::is_empty) {
        return Err(ZecliError::Usage(format!(
            "invalid ZEC amount '{trimmed}': no digits provided"
        )));
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ZecliError::Usage(format!(
            "invalid ZEC amount '{trimmed}': non-digit character in whole part"
        )));
    }

    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u64>()
            .map_err(|_| ZecliError::Usage(format!("ZEC amount '{trimmed}' overflows u64")))?
    };

    let frac: u64 = match frac_str {
        None | Some("") => 0,
        Some(f) => {
            if f.len() > 8 {
                return Err(ZecliError::Usage(format!(
                    "invalid ZEC amount '{trimmed}': maximum precision is 8 decimal places (1 zatoshi)"
                )));
            }
            if !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ZecliError::Usage(format!(
                    "invalid ZEC amount '{trimmed}': non-digit character in fractional part"
                )));
            }
            let padded = format!("{f:0<8}");
            padded.parse::<u64>().map_err(|_| {
                ZecliError::Usage(format!("invalid fractional ZEC amount '{trimmed}'"))
            })?
        }
    };

    whole
        .checked_mul(ZATOSHIS_PER_ZEC)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| ZecliError::Usage(format!("ZEC amount '{trimmed}' overflows zatoshis")))
}
