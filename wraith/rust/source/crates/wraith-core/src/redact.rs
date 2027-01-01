use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static Vec<(Regex, &'static str)> {
    static PATS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
                    .unwrap(),
                "[REDACTED_PRIVATE_KEY]",
            ),
            (
                Regex::new(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}").unwrap(),
                "$1[REDACTED]",
            ),
            (
                Regex::new(r"(?i)(https?://)([^:@/\s]+):([^@/\s]+)@").unwrap(),
                "${1}[REDACTED]:[REDACTED]@",
            ),
            (
                Regex::new(r"(?i)([?&](?:token|api_key|apikey|secret|password|passwd|auth|access_token)=)([^&\s]+)")
                    .unwrap(),
                "$1[REDACTED]",
            ),
            (
                Regex::new(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
                    .unwrap(),
                "[REDACTED_TOKEN]",
            ),
        ]
    })
}

/// Redact secrets, private keys, bearer tokens, URL credentials, and secret query params.
pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for (re, repl) in patterns() {
        out = re.replace_all(&out, *repl).into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
use super::*;

    #[test]
    fn redacts_bearer_token() {

 assert_eq!(redact("Authorization: Bearer abcdef123456"),"Authorization: Bearer [REDACTED]");

    }

    #[test]
    fn redacts_url_credentials() {

 let r=redact("https://alice:hunter2@example.com/a");
 assert!(r.starts_with("https://[REDACTED]:[REDACTED]@example.com"));
 assert!(!r.contains("hunter2") && !r.contains("alice"));

    }

    #[test]
    fn redacts_secret_query_parameter() {

 assert_eq!(redact("https://example.com/?token=xyz999"),"https://example.com/?token=[REDACTED]");

    }

    #[test]
    fn redacts_private_key() {

 assert_eq!(redact("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"),"[REDACTED_PRIVATE_KEY]");

    }

    #[test]
    fn redaction_preserves_normal_text() {

 assert_eq!(redact("ordinary status message"),"ordinary status message");

    }
}
