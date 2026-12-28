use serde_json::Value;

use crate::secrets::redact_text;

/// Redact free text and bound its size before persisting it.
pub fn safe_text(text: &str, max_chars: usize) -> String {
    let redacted = redact_text(text).text;
    if redacted.chars().count() <= max_chars {
        redacted
    } else {
        let mut out: String = redacted.chars().take(max_chars).collect();
        out.push_str("\n…[truncated]");
        out
    }
}

/// Redact every string inside a JSON payload.
pub fn redact_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(safe_text(text, 16_000)),
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), redact_value(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Whether a file name/path looks secret-bearing even before reading content.
pub fn secret_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if matches!(
        name,
        ".env" | ".env.local" | ".env.production" | "id_rsa" | "id_ed25519" | ".npmrc" | ".pypirc"
    ) {
        return true;
    }
    lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || name.starts_with(".env.")
        || name == "credentials"
        || name == "credentials.json"
}
