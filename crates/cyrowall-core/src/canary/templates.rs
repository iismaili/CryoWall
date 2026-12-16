//! Unpredictable synthetic canary naming & PII-free decoy document generators (`SR-CAN-01`, `ADR-005`).
//!
//! Safety guarantees:
//! - Filenames are derived per installation seed + protected root + slot + generation (zero fixed global names).
//! - Placement uses lexicographically early and late prefixes as a **probabilistic** heuristic for common
//!   directory traversal orders — never claimed as a detection guarantee.
//! - Content is strictly synthetic, bounded (`512..=16384` bytes), non-executable, and validated to contain
//!   zero personal data (PII) or secrets.

use serde::{Deserialize, Serialize};

use crate::config::{MAX_CANARY_SIZE_BYTES, MIN_CANARY_SIZE_BYTES};
use crate::error::CyroWallError;
use crate::sha256::{hex_encode, sha256_bytes};

/// Target lexical position within a directory listing (probabilistic traversal heuristic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryPosition {
    /// Sorts before typical alphabetic filenames in ascending traversals (`00_`/`01_`/`aa_`).
    Early,
    /// Sorts after typical alphabetic filenames in ascending traversals (`zz_`/`z9_`), hit early in reverse traversals.
    Late,
}

/// Minimal realistic non-executable decoy document format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryFormat {
    PlainText,
    Csv,
    MinimalPdf,
}

impl CanaryFormat {
    /// File extension without leading dot.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::PlainText => "txt",
            Self::Csv => "csv",
            Self::MinimalPdf => "pdf",
        }
    }

    /// Deterministically assigns a varied document format for a slot index.
    pub const fn for_slot(slot: u8) -> Self {
        match slot % 3 {
            0 => Self::PlainText,
            1 => Self::MinimalPdf,
            _ => Self::Csv,
        }
    }
}

/// Assigns alternating `Early` / `Late` positions across configured slots (`0 -> Early`, `1 -> Late`, ...).
pub const fn position_for_slot(slot: u8) -> CanaryPosition {
    if slot.is_multiple_of(2) {
        CanaryPosition::Early
    } else {
        CanaryPosition::Late
    }
}

/// Derives an opaque redacted canary identifier safe for general operational logs (`DATA_HANDLING.md` §2).
pub fn derive_canary_id(
    install_seed: &[u8; 32],
    root_label: &str,
    slot: u8,
    generation: u32,
) -> String {
    let mut input = Vec::with_capacity(64 + root_label.len());
    input.extend_from_slice(b"cyrowall-canary-id-v1:");
    input.extend_from_slice(install_seed);
    input.push(b':');
    input.extend_from_slice(root_label.as_bytes());
    input.push(b':');
    input.push(slot);
    input.extend_from_slice(&generation.to_le_bytes());

    let digest = sha256_bytes(&input);
    format!("cnr-{}", hex_encode(&digest[..8]))
}

/// Derives an installation-specific, inconspicuous canary filename (`SR-CAN-01`, `ADR-005`).
///
/// Never embeds global markers like `cyrowall`, `canary`, or `decoy`.
pub fn derive_canary_filename(
    install_seed: &[u8; 32],
    root_label: &str,
    slot: u8,
    generation: u32,
    position: CanaryPosition,
    format: CanaryFormat,
) -> String {
    const EARLY_PREFIXES: &[&str] = &["00", "01", "02", "aa"];
    const LATE_PREFIXES: &[&str] = &["zz", "zy", "z9", "z8"];
    const STEMS: &[&str] = &[
        "notes", "ledger", "index", "summary", "outline", "archive", "sheet", "memo",
    ];

    let mut input = Vec::with_capacity(64 + root_label.len());
    input.extend_from_slice(b"cyrowall-canary-name-v1:");
    input.extend_from_slice(install_seed);
    input.push(b':');
    input.extend_from_slice(root_label.as_bytes());
    input.push(b':');
    input.push(slot);
    input.extend_from_slice(&generation.to_le_bytes());
    let digest = sha256_bytes(&input);

    let prefix = match position {
        CanaryPosition::Early => EARLY_PREFIXES[(digest[0] as usize) % EARLY_PREFIXES.len()],
        CanaryPosition::Late => LATE_PREFIXES[(digest[0] as usize) % LATE_PREFIXES.len()],
    };
    let stem = STEMS[(digest[1] as usize) % STEMS.len()];
    let token = hex_encode(&digest[2..5]); // 6 unpredictable hex chars

    format!("{prefix}_{stem}_{token}.{}", format.extension())
}

/// Generates a bounded, realistic, strictly synthetic decoy document with zero PII or secrets.
pub fn generate_synthetic_decoy(
    install_seed: &[u8; 32],
    canary_id: &str,
    format: CanaryFormat,
    target_size: usize,
) -> Result<Vec<u8>, CyroWallError> {
    if !(MIN_CANARY_SIZE_BYTES..=MAX_CANARY_SIZE_BYTES).contains(&target_size) {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "canary target size {target_size} outside {MIN_CANARY_SIZE_BYTES}..={MAX_CANARY_SIZE_BYTES}"
        )));
    }

    // Per-canary synthetic tag (derived from seed + id, never leaking install_seed itself).
    let mut tag_input = Vec::with_capacity(48 + canary_id.len());
    tag_input.extend_from_slice(b"cyrowall-canary-body-v1:");
    tag_input.extend_from_slice(install_seed);
    tag_input.extend_from_slice(canary_id.as_bytes());
    let tag_hash = sha256_bytes(&tag_input);
    let doc_ref = hex_encode(&tag_hash[..6]).to_ascii_uppercase();

    let bytes = match format {
        CanaryFormat::PlainText => build_plain_text(&doc_ref, target_size),
        CanaryFormat::Csv => build_csv(&doc_ref, target_size),
        CanaryFormat::MinimalPdf => build_minimal_pdf(&doc_ref, target_size),
    };

    validate_synthetic_content(&bytes)?;
    Ok(bytes)
}

fn build_plain_text(doc_ref: &str, target_size: usize) -> Vec<u8> {
    let mut out = String::with_capacity(target_size + 64);
    out.push_str(&format!(
        "PROJECT REFERENCE ARCHIVE ({doc_ref})\n\
         Domain: records.example.invalid\n\
         Classification: Synthetic Non-Personal Reference Sample\n\
         ------------------------------------------------------------\n"
    ));

    let mut row: u32 = 1;
    while out.len() < target_size {
        out.push_str(&format!(
            "Entry {row:04}: quarterly catalog checkpoint alpha-{row:03} (status: archived, ref: {doc_ref})\n"
        ));
        row = row.saturating_add(1);
    }

    let mut bytes = out.into_bytes();
    bytes.truncate(target_size);
    if let Some(last) = bytes.last_mut() {
        *last = b'\n';
    }
    bytes
}

fn build_csv(doc_ref: &str, target_size: usize) -> Vec<u8> {
    let mut out = String::with_capacity(target_size + 64);
    out.push_str("item_code,category,quantity,unit,reference_host\n");

    let mut row: u32 = 1;
    while out.len() < target_size {
        let qty = (row.wrapping_mul(17) % 97) + 1;
        out.push_str(&format!(
            "REF-{doc_ref}-{row:04},synthetic_catalog,{qty},units,catalog.example.invalid\n"
        ));
        row = row.saturating_add(1);
    }

    let mut bytes = out.into_bytes();
    bytes.truncate(target_size);
    if let Some(last) = bytes.last_mut() {
        *last = b'\n';
    }
    bytes
}

fn build_minimal_pdf(doc_ref: &str, target_size: usize) -> Vec<u8> {
    let stream_text = format!(
        "BT /F1 11 Tf 72 720 Td (Synthetic Reference Document {doc_ref} - example.invalid) Tj ET"
    );
    let header = "%PDF-1.4\n";
    let obj1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
    let obj2 = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
    let obj3 = "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n";
    let obj4 = format!(
        "4 0 obj\n<< /Length {} >>\nstream\n{stream_text}\nendstream\nendobj\n",
        stream_text.len()
    );
    let obj5 = "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n";

    let mut body = String::with_capacity(target_size + 128);
    body.push_str(header);
    let off1 = body.len();
    body.push_str(obj1);
    let off2 = body.len();
    body.push_str(obj2);
    let off3 = body.len();
    body.push_str(obj3);
    let off4 = body.len();
    body.push_str(&obj4);
    let off5 = body.len();
    body.push_str(obj5);

    let xref_offset = body.len();
    let xref = format!(
        "xref\n0 6\n\
         0000000000 65535 f \n\
         {off1:010} 00000 n \n\
         {off2:010} 00000 n \n\
         {off3:010} 00000 n \n\
         {off4:010} 00000 n \n\
         {off5:010} 00000 n \n\
         trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n"
    );
    body.push_str(&xref);

    let eof = "%%EOF\n";
    // Pad with valid PDF comments before `%%EOF` to reach bounded target_size without corrupting xref offsets.
    let mut line_idx: u32 = 1;
    while body.len() + eof.len() < target_size {
        let remaining = target_size - body.len() - eof.len();
        let comment = format!("% synthetic-padding-{doc_ref}-{line_idx:04}\n");
        if remaining >= comment.len() {
            body.push_str(&comment);
        } else if remaining >= 2 {
            body.push('%');
            for _ in 0..(remaining - 2) {
                body.push('0');
            }
            body.push('\n');
            break;
        } else {
            break;
        }
        line_idx = line_idx.saturating_add(1);
    }
    body.push_str(eof);
    body.into_bytes()
}

/// Validates that generated decoy bytes contain zero real PII, zero secrets, zero executable
/// headers, and zero global self-identifying canary markers.
pub fn validate_synthetic_content(bytes: &[u8]) -> Result<(), CyroWallError> {
    if bytes.len() < MIN_CANARY_SIZE_BYTES || bytes.len() > MAX_CANARY_SIZE_BYTES {
        return Err(CyroWallError::CanaryLifecycleFailure(format!(
            "canary content size {} outside allowed bounds {}..={}",
            bytes.len(),
            MIN_CANARY_SIZE_BYTES,
            MAX_CANARY_SIZE_BYTES
        )));
    }

    // Never emit executable headers.
    if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"#!") || bytes.starts_with(b"MZ") {
        return Err(CyroWallError::CanaryLifecycleFailure(
            "canary content must never carry executable magic bytes".to_owned(),
        ));
    }

    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    const FORBIDDEN_MARKERS: &[&str] = &[
        "-----begin",
        "bearer ",
        "password=",
        "secret=",
        "api_key=",
        "token=",
        "ghp_",
        "akia",
        "sk-",
        "@gmail.",
        "@outlook.",
        "@hotmail.",
        "@yahoo.",
        "@icloud.",
        "@proton.",
        "cyrowall_canary",
        "cyrowall-canary",
        "honeypot",
        "do_not_touch",
    ];

    for marker in FORBIDDEN_MARKERS {
        if text.contains(marker) {
            return Err(CyroWallError::CanaryLifecycleFailure(format!(
                "canary content rejected due to forbidden marker '{marker}'"
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_unpredictable_names_per_installation_seed() {
        let seed_a = [0x11u8; 32];
        let seed_b = [0x22u8; 32];

        let name_a = derive_canary_filename(
            &seed_a,
            "Documents",
            0,
            1,
            CanaryPosition::Early,
            CanaryFormat::PlainText,
        );
        let name_b = derive_canary_filename(
            &seed_b,
            "Documents",
            0,
            1,
            CanaryPosition::Early,
            CanaryFormat::PlainText,
        );

        assert_ne!(name_a, name_b);
        assert!(!name_a.to_ascii_lowercase().contains("cyrowall"));
        assert!(!name_a.to_ascii_lowercase().contains("canary"));
        assert!(!name_a.to_ascii_lowercase().contains("decoy"));
    }

    #[test]
    fn early_and_late_positions_bracket_typical_sorted_directory_entries() {
        let seed = [0x42u8; 32];
        let early = derive_canary_filename(
            &seed,
            "Documents",
            0,
            1,
            CanaryPosition::Early,
            CanaryFormat::PlainText,
        );
        let late = derive_canary_filename(
            &seed,
            "Documents",
            1,
            1,
            CanaryPosition::Late,
            CanaryFormat::MinimalPdf,
        );

        let mut entries = [
            "budget_2026.xlsx".to_owned(),
            "invoice.pdf".to_owned(),
            "meeting_notes.txt".to_owned(),
            "report.docx".to_owned(),
            early.clone(),
            late.clone(),
        ];
        entries.sort();
        assert_eq!(entries.first(), Some(&early));
        assert_eq!(entries.last(), Some(&late));
    }

    #[test]
    fn all_decoy_formats_pass_pii_and_size_validation() {
        let seed = [0x77u8; 32];
        for fmt in [
            CanaryFormat::PlainText,
            CanaryFormat::Csv,
            CanaryFormat::MinimalPdf,
        ] {
            let body = generate_synthetic_decoy(&seed, "cnr-0123456789abcdef", fmt, 2048)
                .expect("valid decoy");
            assert_eq!(body.len(), 2048);
            validate_synthetic_content(&body).expect("passes safety validator");
            if fmt == CanaryFormat::MinimalPdf {
                assert!(body.starts_with(b"%PDF-1.4\n"));
                assert!(body.ends_with(b"%%EOF\n"));
            }
        }
    }

    #[test]
    fn validator_rejects_secrets_pii_and_executables() {
        let mut bad = vec![b'a'; 600];
        bad[..4].copy_from_slice(b"\x7fELF");
        assert!(validate_synthetic_content(&bad).is_err());

        let mut secret = b"Authorization: Bearer fake_token_value_12345\n".to_vec();
        secret.resize(600, b' ');
        assert!(validate_synthetic_content(&secret).is_err());

        let mut email = b"contact: person@gmail.com\n".to_vec();
        email.resize(600, b' ');
        assert!(validate_synthetic_content(&email).is_err());
    }
}
