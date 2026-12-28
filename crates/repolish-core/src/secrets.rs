use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// One redaction that happened in text. The secret value is never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionHit {
    pub rule: String,
    pub line: usize,
}

/// Result of redacting a text block.
#[derive(Debug, Clone)]
pub struct RedactionResult {
    pub text: String,
    pub hits: Vec<RedactionHit>,
}

impl RedactionResult {
    #[must_use]
    pub fn count(&self) -> usize {
        self.hits.len()
    }
}

struct Rule {
    id: &'static str,
    regex: Regex,
    replacement: &'static str,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut rules = Vec::new();
        let mut add = |id: &'static str, pattern: &str, replacement: &'static str| {
            let regex = Regex::new(pattern).unwrap_or_else(|error| {
                panic!("invalid built-in secret redaction rule {id}: {error}")
            });
            rules.push(Rule {
                id,
                regex,
                replacement,
            });
        };

        add(
            "private-key-block",
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED:private-key]",
        );
        add(
            "private-key-header",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED:private-key]",
        );
        add(
            "aws-access-key",
            r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b",
            "[REDACTED:aws-access-key]",
        );
        add(
            "github-token",
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
            "[REDACTED:github-token]",
        );
        add(
            "openai-anthropic-key",
            r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b",
            "[REDACTED:api-key]",
        );
        add(
            "provider-key-management-url",
            r#"https://(?:openrouter\.ai|platform\.openai\.com|console\.anthropic\.com)[^\s\"'<>]+"#,
            "[REDACTED:provider-console-url]",
        );
        add(
            "google-api-key",
            r"\bAIza[0-9A-Za-z_-]{30,}\b",
            "[REDACTED:google-api-key]",
        );
        add(
            "slack-token",
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            "[REDACTED:slack-token]",
        );
        add(
            "jwt",
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            "[REDACTED:jwt]",
        );
        add(
            "bearer-token",
            r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}",
            "Bearer [REDACTED:token]",
        );
        add(
            "url-credentials",
            r"(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@",
            "$1[REDACTED:credentials]@",
        );
        add(
            "env-secret",
            r#"(?m)^([ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*[ \t]*=[ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s#\r\n]+)"#,
            "$1[REDACTED:env-secret]",
        );
        add(
            "json-or-config-secret",
            r#"(?i)(["']?(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|password|passwd|private[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["'])([^"'\r\n]{6,})(["'])"#,
            "$1[REDACTED:secret]$3",
        );
        add(
            "aws-secret-access-key",
            r"(?i)\baws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{30,}",
            "aws_secret_access_key=[REDACTED:aws-secret]",
        );
        rules
    })
}

/// Redact credential-looking text. The original secret values are never
/// returned or recorded in hits.
#[must_use]
pub fn redact_text(input: &str) -> RedactionResult {
    let mut current = input.to_owned();
    let mut hits = Vec::new();
    for rule in rules() {
        if !rule.regex.is_match(&current) {
            continue;
        }
        // Compute line numbers before replacing so offsets stay meaningful.
        let mut local = Vec::new();
        for found in rule.regex.find_iter(&current) {
            let line = current[..found.start()]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            local.push(line);
        }
        let replaced = rule
            .regex
            .replace_all(&current, rule.replacement)
            .into_owned();
        if replaced != current {
            for line in local {
                hits.push(RedactionHit {
                    rule: rule.id.to_owned(),
                    line,
                });
            }
            current = replaced;
        }
    }
    RedactionResult {
        text: current,
        hits,
    }
}

/// Whether a text contains anything that matches the redaction rules.
#[must_use]
pub fn contains_secret(input: &str) -> bool {
    rules().iter().any(|rule| rule.regex.is_match(input))
}

/// Unique rule ids found in text, in stable order.
#[must_use]
pub fn matching_rules(input: &str) -> Vec<String> {
    let mut found = Vec::new();
    for rule in rules() {
        if rule.regex.is_match(input) && !found.iter().any(|item: &String| item == rule.id) {
            found.push(rule.id.to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_tokens_without_returning_values() {
        let input = format!(
            "token = sk-{}\nAPI_KEY={}\n",
            "abcdefghijklmnopqrstuvwxyz123456", "supersecretvalue"
        );
        let result = redact_text(&input);
        assert!(!result.text.contains("sk-abc"));
        assert!(!result.text.contains("supersecretvalue"));
        assert!(result.text.contains("[REDACTED"));
        assert!(!result.hits.is_empty());
    }

    #[test]
    fn redacts_private_keys_and_urls() {
        let key_header = format!("-----BEGIN {} PRIVATE KEY-----", "RSA");
        let key_footer = format!("-----END {} PRIVATE KEY-----", "RSA");
        let input = format!(
            "{key_header}\nMIIEowIBAAKCAQEA\n{key_footer}\n{}://{}@{}/app",
            "postgres", "user:pass", "db.local"
        );
        let result = redact_text(&input);
        assert!(!result.text.contains("MIIEowIBAAKCAQEA"));
        assert!(!result.text.contains("user:pass"));
        assert!(result.text.contains("[REDACTED:credentials]"));
    }
}
