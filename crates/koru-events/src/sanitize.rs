//! Sanitization and redaction helpers for untrusted OS metadata (`DH-04`, `SR-ATTR-01`).

/// Placeholder replacing full paths in non-root logs, notifications, and IPC summaries.
pub const REDACTED_PATH_PLACEHOLDER: &str = "<redacted-path>";

/// Placeholder replacing sensitive values (tokens, passwords, bearer credentials).
pub const REDACTED_SECRET_PLACEHOLDER: &str = "<redacted-secret>";

/// Maximum length of a sanitized command-line summary in root-only incident records.
pub const MAX_CMDLINE_SUMMARY_BYTES: usize = 160;

/// Strips ANSI CSI/OSC escape sequences and C0/C1 control characters (including CR/LF/NUL)
/// from untrusted strings, bounding the output to `max_bytes` on a valid UTF-8 boundary.
pub fn sanitize_untrusted_text(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Strip CSI (`ESC [ ... final`) or OSC (`ESC ] ... BEL/ST`) sequences.
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }

        let normalized = if ch == '\t' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };

        if out.len() + normalized.len_utf8() > max_bytes {
            break;
        }
        out.push(normalized);
    }

    out
}

/// Redacts a full filesystem path for general logs, notifications, and unprivileged IPC.
///
/// Never exposes personal file names or full home directory paths (`DH-04`).
pub fn redact_path_for_display(root_label: Option<&str>) -> String {
    match root_label {
        Some(label) => {
            let clean = sanitize_untrusted_text(label, 64);
            if clean.is_empty() {
                REDACTED_PATH_PLACEHOLDER.to_owned()
            } else {
                format!("<root:{clean}>")
            }
        }
        None => REDACTED_PATH_PLACEHOLDER.to_owned(),
    }
}

/// Produces a bounded, secret-masked command-line summary for root-only incident records.
///
/// General operational logs, notifications, and LLM payloads must never include even this summary.
pub fn redact_cmdline_summary(raw_cmdline: &str) -> String {
    let clean = sanitize_untrusted_text(raw_cmdline, MAX_CMDLINE_SUMMARY_BYTES * 4);
    let mut masked_parts = Vec::new();
    let mut mask_next = false;

    for token in clean.split_whitespace() {
        if mask_next {
            masked_parts.push(REDACTED_SECRET_PLACEHOLDER.to_owned());
            mask_next = false;
            continue;
        }

        let lower = token.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" || lower == "token" {
            masked_parts.push(token.to_owned());
            mask_next = true;
            continue;
        }

        if let Some((key, _val)) = token.split_once('=')
            && is_sensitive_key(&key.to_ascii_lowercase())
        {
            masked_parts.push(format!("{key}={REDACTED_SECRET_PLACEHOLDER}"));
            continue;
        }

        if is_sensitive_flag(&lower) {
            masked_parts.push(token.to_owned());
            mask_next = true;
            continue;
        }

        masked_parts.push(token.to_owned());
    }

    let joined = masked_parts.join(" ");
    sanitize_untrusted_text(&joined, MAX_CMDLINE_SUMMARY_BYTES)
}

fn is_sensitive_key(key_lower: &str) -> bool {
    let trimmed = key_lower.trim_start_matches('-');
    matches!(
        trimmed,
        "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "token"
            | "access_token"
            | "refresh_token"
            | "api_key"
            | "apikey"
            | "api-key"
            | "secret"
            | "client_secret"
            | "auth"
            | "authorization"
            | "private_key"
            | "key"
    ) || trimmed.contains("password")
        || trimmed.contains("secret")
        || trimmed.contains("token")
        || trimmed.contains("apikey")
        || trimmed.contains("api_key")
}

fn is_sensitive_flag(flag_lower: &str) -> bool {
    matches!(
        flag_lower,
        "-p" | "--password"
            | "--passwd"
            | "--token"
            | "--api-key"
            | "--apikey"
            | "--secret"
            | "--auth"
            | "--authorization"
            | "-k"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_and_control_characters() {
        let dirty = "evil\x1b[31m-proc\x1b[0m\r\nFAKE_LOG=true\0tail";
        let clean = sanitize_untrusted_text(dirty, 64);
        assert_eq!(clean, "evil-procFAKE_LOG=truetail");
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\x1b'));
    }

    #[test]
    fn redacts_paths_without_leaking_filenames() {
        assert_eq!(
            redact_path_for_display(Some("Documents")),
            "<root:Documents>"
        );
        assert_eq!(redact_path_for_display(None), "<redacted-path>");
        assert_eq!(
            redact_path_for_display(Some("Docs\nINJECT")),
            "<root:DocsINJECT>"
        );
    }

    #[test]
    fn masks_secrets_and_bounds_cmdline_summary() {
        let raw = "python3 backup.py --password=supersecret --token tok123 Authorization: Bearer abc.def.ghi";
        let summary = redact_cmdline_summary(raw);
        assert!(!summary.contains("supersecret"));
        assert!(!summary.contains("tok123"));
        assert!(!summary.contains("abc.def.ghi"));
        assert!(summary.contains(REDACTED_SECRET_PLACEHOLDER));
        assert!(summary.len() <= MAX_CMDLINE_SUMMARY_BYTES);
    }
}
