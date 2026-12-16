//! Bounded off-hot-path magic-byte file type classifier and Shannon entropy sampler
//! (`DH-01`, `SR-DOS-01..02`, `README.md` §2).
//!
//! Safety invariants:
//! - Never reads full files by default; strictly capped by `max_sample_bytes_per_file` (`<= 16 KiB`).
//! - Never stores, logs, or returns raw file bytes (`DH-01`); only numeric entropy & magic class leave this module.
//! - Enforces per-window sample-count and byte-read budgets so an event flood cannot starve CPU/I/O.
//! - High entropy alone is never a standalone decision signal; magic-byte context distinguishes
//!   inherently compressed/media/archive/encrypted formats from opaque transformed user files.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::detection::config::{EntropyBudgetConfig, FileTypeWeightPolicy};
use crate::error::CyroWallError;

/// Coarse magic-byte file type classification used as entropy context.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTypeClass {
    /// UTF-8/ASCII text, source code, CSV, JSON, XML, Markdown.
    PlainTextStructured,
    /// Structured document containers (DOCX/ODT/XLSX/PPTX/JAR — ZIP magic with user docs).
    DocumentContainerZip,
    /// Inherently compressed archives (GZIP, ZSTD, XZ, BZIP2, 7z, TAR, ZIP).
    InherentlyCompressedArchive,
    /// Inherently compressed media (PNG, JPEG, WebP, GIF, MP4/MOV, MKV/WebM, PDF, OGG, FLAC, MP3).
    InherentlyCompressedMedia,
    /// Recognized legitimate encryption containers (OpenPGP/GPG, Age, LUKS).
    InherentlyEncryptedFormat,
    /// Binaries or databases (ELF, SQLite).
    BinaryExecutableOrDb,
    /// No recognized magic header and non-text bytes (candidate encrypted/random payload).
    #[default]
    UnknownOpaque,
}

impl FileTypeClass {
    /// Returns true if this file format is naturally high-entropy without indicating ransomware.
    pub const fn is_naturally_high_entropy(self) -> bool {
        matches!(
            self,
            Self::InherentlyCompressedArchive
                | Self::InherentlyCompressedMedia
                | Self::InherentlyEncryptedFormat
                | Self::DocumentContainerZip
        )
    }

    /// Returns the configured basis-point scaling factor for this file type class.
    pub const fn weight_bps(self, policy: &FileTypeWeightPolicy) -> u16 {
        match self {
            Self::PlainTextStructured => policy.plaintext_bps,
            Self::DocumentContainerZip => policy.document_container_bps,
            Self::InherentlyCompressedArchive => policy.archive_compressed_bps,
            Self::InherentlyCompressedMedia => policy.media_compressed_bps,
            Self::InherentlyEncryptedFormat => policy.encrypted_format_bps,
            Self::BinaryExecutableOrDb => policy.binary_or_db_bps,
            Self::UnknownOpaque => policy.unknown_opaque_bps,
        }
    }
}

/// Numeric-only output of bounded entropy & magic-byte sampling (zero file contents retained).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntropyObservation {
    /// Detected file type class from header magic bytes.
    pub file_type: FileTypeClass,
    /// Previously known file type class for the same `(device_id, inode)` if cached.
    pub previous_file_type: Option<FileTypeClass>,
    /// Shannon entropy in milli-bits/byte (`0..=8000`, e.g. `7850` == `7.850 bits/byte`).
    pub entropy_mbits: u32,
    /// Signed before->after entropy delta in milli-bits/byte, when baseline existed.
    pub delta_mbits: Option<i32>,
    /// Number of bytes inspected (always `<= max_sample_bytes_per_file`).
    pub bytes_sampled: usize,
    /// True when the sample is opaque high-entropy (or strong positive delta on non-benign format).
    pub is_suspicious_high_entropy: bool,
    /// True when high entropy is explained by a naturally compressed/media/archive/encrypted header.
    pub is_benign_high_entropy: bool,
    /// True when a previously recognized plaintext/document magic header became `UnknownOpaque` + high entropy.
    pub magic_destroyed: bool,
}

/// Outcome of requesting an off-hot-path entropy sample under budget constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleOutcome {
    /// Sample computed within CPU/byte/frequency budgets.
    Sampled(EntropyObservation),
    /// Sampling disabled by configuration.
    Disabled,
    /// Sample skipped because per-window sample count or byte budget was exhausted (`SR-DOS-02`).
    BudgetExhausted,
    /// File was empty or too small (`< 64 B`) for statistically meaningful Shannon entropy.
    TooSmall,
}

/// Computes Shannon entropy in bits/byte (`0.0..=8.0`) over a bounded byte slice.
pub fn shannon_entropy_bits(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy.clamp(0.0, 8.0)
}

/// Computes Shannon entropy rounded to milli-bits/byte (`0..=8000`).
pub fn shannon_entropy_mbits(bytes: &[u8]) -> u32 {
    (shannon_entropy_bits(bytes) * 1000.0).round() as u32
}

/// Classifies a file from its leading header bytes (and optional extension hint for ZIP-based docs).
///
/// Extension is NEVER trusted alone; it only disambiguates ZIP-magic (`PK\x03\x04`) between
/// archive vs office document container.
pub fn classify_magic_bytes(header: &[u8], extension_hint: Option<&str>) -> FileTypeClass {
    if header.len() >= 4 {
        // ZIP / DOCX / ODT / XLSX / PPTX / JAR
        if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
            if let Some(ext) = extension_hint {
                let lower = ext.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub"
                ) {
                    return FileTypeClass::DocumentContainerZip;
                }
            }
            return FileTypeClass::InherentlyCompressedArchive;
        }
        // ZSTD
        if header.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            return FileTypeClass::InherentlyCompressedArchive;
        }
        // XZ
        if header.len() >= 6 && header.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
            return FileTypeClass::InherentlyCompressedArchive;
        }
        // 7z
        if header.len() >= 6 && header.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
            return FileTypeClass::InherentlyCompressedArchive;
        }
        // PNG
        if header.len() >= 8
            && header.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a])
        {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // PDF
        if header.starts_with(b"%PDF-") {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // GIF
        if header.len() >= 6 && (header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a")) {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // RIFF / WebP / AVI / WAV
        if header.len() >= 12 && header.starts_with(b"RIFF") {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // MP4 / MOV / HEIF (`ftyp` at offset 4)
        if header.len() >= 12 && &header[4..8] == b"ftyp" {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // Matroska / WebM EBML
        if header.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // OGG / FLAC
        if header.starts_with(b"OggS") || header.starts_with(b"fLaC") {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // Age encryption (`age-encryption.org/v1`)
        if header.starts_with(b"age-encryption.org/") {
            return FileTypeClass::InherentlyEncryptedFormat;
        }
        // LUKS container (`LUKS\xba\xbe`)
        if header.len() >= 6 && header.starts_with(&[b'L', b'U', b'K', b'S', 0xba, 0xbe]) {
            return FileTypeClass::InherentlyEncryptedFormat;
        }
        // ASCII-armored OpenPGP / GPG
        if header.starts_with(b"-----BEGIN PGP ") {
            return FileTypeClass::InherentlyEncryptedFormat;
        }
        // SQLite 3
        if header.len() >= 16 && header.starts_with(b"SQLite format 3\0") {
            return FileTypeClass::BinaryExecutableOrDb;
        }
        // ELF binary
        if header.starts_with(&[0x7f, b'E', b'L', b'F']) {
            return FileTypeClass::BinaryExecutableOrDb;
        }
    }

    if header.len() >= 3 {
        // BZIP2
        if header.starts_with(b"BZh") {
            return FileTypeClass::InherentlyCompressedArchive;
        }
        // JPEG
        if header.starts_with(&[0xff, 0xd8, 0xff]) {
            return FileTypeClass::InherentlyCompressedMedia;
        }
        // MP3 with ID3 tag
        if header.starts_with(b"ID3") {
            return FileTypeClass::InherentlyCompressedMedia;
        }
    }

    if header.len() >= 2 {
        // GZIP
        if header.starts_with(&[0x1f, 0x8b]) {
            return FileTypeClass::InherentlyCompressedArchive;
        }
        // Binary OpenPGP packet tags (old-format tag 1/3: 0x85/0x8c, new-format tag 1/3: 0xc1/0xc3)
        if matches!(header[0], 0x85 | 0x8c | 0xc1 | 0xc3)
            && matches!(extension_hint, Some("gpg" | "pgp" | "asc"))
        {
            return FileTypeClass::InherentlyEncryptedFormat;
        }
    }

    // POSIX ustar TAR magic at offset 257
    if header.len() >= 262 && &header[257..262] == b"ustar" {
        return FileTypeClass::InherentlyCompressedArchive;
    }

    // Heuristic check for UTF-8 / ASCII printable structured text (no NUL bytes, >= 85% printable/whitespace)
    if !header.is_empty() && !header.contains(&0) {
        let check_len = header.len().min(512);
        let printable = header[..check_len]
            .iter()
            .filter(|&&b| {
                b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n') || b >= 0x80
            })
            .count();
        if printable * 100 >= check_len * 85 && std::str::from_utf8(&header[..check_len]).is_ok() {
            return FileTypeClass::PlainTextStructured;
        }
    }

    FileTypeClass::UnknownOpaque
}

#[derive(Debug, Clone, Copy)]
struct BaselineSample {
    file_type: FileTypeClass,
    entropy_mbits: u32,
    last_seen_ns: u64,
}

/// Statistics for visibility into entropy sampler budgets and cache evictions.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntropySamplerStats {
    pub samples_completed: u64,
    pub samples_budget_skipped: u64,
    pub samples_too_small: u64,
    pub bytes_sampled_total: u64,
    pub baseline_evictions: u64,
}

/// Bounded off-hot-path entropy sampler with monotonic budget window & before/after baseline cache.
#[derive(Debug)]
pub struct EntropySampler {
    config: EntropyBudgetConfig,
    window_ns: u64,
    window_start_ns: u64,
    window_samples_used: u32,
    window_bytes_used: u64,
    baselines: HashMap<(u64, u64), BaselineSample>,
    stats: EntropySamplerStats,
}

impl EntropySampler {
    /// Creates a new bounded entropy sampler for a monotonic window duration `window_ns`.
    pub fn new(config: EntropyBudgetConfig, window_ns: u64) -> Self {
        let cap = config.max_baseline_entries.max(16);
        Self {
            config,
            window_ns: window_ns.max(1_000_000_000),
            window_start_ns: 0,
            window_samples_used: 0,
            window_bytes_used: 0,
            baselines: HashMap::with_capacity(cap.min(1024)),
            stats: EntropySamplerStats::default(),
        }
    }

    /// Records a known "before" state for `(device_id, inode)` without consuming budget (useful for
    /// tests or pre-modification baselines).
    pub fn seed_baseline(
        &mut self,
        file_key: (u64, u64),
        file_type: FileTypeClass,
        entropy_mbits: u32,
        now_monotonic_ns: u64,
    ) {
        self.insert_baseline(
            file_key,
            BaselineSample {
                file_type,
                entropy_mbits: entropy_mbits.min(8000),
                last_seen_ns: now_monotonic_ns,
            },
        );
    }

    /// Analyzes a bounded in-memory sample slice (truncated to `max_sample_bytes_per_file`).
    ///
    /// Raw bytes are never stored or returned (`DH-01`).
    pub fn analyze_bytes(
        &mut self,
        file_key: Option<(u64, u64)>,
        bytes: &[u8],
        extension_hint: Option<&str>,
        now_monotonic_ns: u64,
    ) -> SampleOutcome {
        if !self.config.enabled {
            return SampleOutcome::Disabled;
        }

        self.maybe_roll_budget_window(now_monotonic_ns);

        if bytes.len() < 64 {
            self.stats.samples_too_small = self.stats.samples_too_small.saturating_add(1);
            return SampleOutcome::TooSmall;
        }

        let sample_len = bytes.len().min(self.config.max_sample_bytes_per_file);
        if self.window_samples_used >= self.config.max_samples_per_window
            || self.window_bytes_used.saturating_add(sample_len as u64)
                > self.config.max_total_bytes_per_window
        {
            self.stats.samples_budget_skipped = self.stats.samples_budget_skipped.saturating_add(1);
            return SampleOutcome::BudgetExhausted;
        }

        self.window_samples_used = self.window_samples_used.saturating_add(1);
        self.window_bytes_used = self.window_bytes_used.saturating_add(sample_len as u64);
        self.stats.samples_completed = self.stats.samples_completed.saturating_add(1);
        self.stats.bytes_sampled_total = self
            .stats
            .bytes_sampled_total
            .saturating_add(sample_len as u64);

        let sample = &bytes[..sample_len];
        let file_type = classify_magic_bytes(sample, extension_hint);
        let entropy_mbits = shannon_entropy_mbits(sample);

        let prev = file_key.and_then(|k| self.baselines.get(&k).copied());
        let delta_mbits = prev.map(|b| (entropy_mbits as i32) - (b.entropy_mbits as i32));
        let previous_file_type = prev.map(|b| b.file_type);

        let is_high = entropy_mbits >= self.config.high_entropy_threshold_mbits;
        let is_large_jump =
            delta_mbits.is_some_and(|d| d >= self.config.entropy_delta_threshold_mbits as i32);

        let magic_destroyed = matches!(
            previous_file_type,
            Some(FileTypeClass::PlainTextStructured | FileTypeClass::DocumentContainerZip)
        ) && file_type == FileTypeClass::UnknownOpaque
            && (is_high || is_large_jump);

        let is_benign_high_entropy = is_high && file_type.is_naturally_high_entropy();
        let is_suspicious_high_entropy = !file_type.is_naturally_high_entropy()
            && (is_high || (is_large_jump && entropy_mbits >= 6800));

        if let Some(key) = file_key {
            self.insert_baseline(
                key,
                BaselineSample {
                    file_type,
                    entropy_mbits,
                    last_seen_ns: now_monotonic_ns,
                },
            );
        }

        SampleOutcome::Sampled(EntropyObservation {
            file_type,
            previous_file_type,
            entropy_mbits,
            delta_mbits,
            bytes_sampled: sample_len,
            is_suspicious_high_entropy,
            is_benign_high_entropy,
            magic_destroyed,
        })
    }

    /// Safely samples at most `max_sample_bytes_per_file` from a regular non-symlink file on disk
    /// (head + tail slice for larger files, never reading the full file by default).
    pub fn sample_regular_file(
        &mut self,
        path: &Path,
        now_monotonic_ns: u64,
    ) -> Result<SampleOutcome, CyroWallError> {
        if !self.config.enabled {
            return Ok(SampleOutcome::Disabled);
        }

        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(CyroWallError::SandboxViolation(
                "entropy sampler refuses non-regular file or symlink".to_owned(),
            ));
        }

        let file_len = meta.len();
        if file_len < 64 {
            self.stats.samples_too_small = self.stats.samples_too_small.saturating_add(1);
            return Ok(SampleOutcome::TooSmall);
        }

        let mut file = File::open(path)?;
        let opened_meta = file.metadata()?;
        if !opened_meta.file_type().is_file() {
            return Err(CyroWallError::SandboxViolation(
                "entropy sampler detected non-regular file after open".to_owned(),
            ));
        }

        #[cfg(unix)]
        let file_key = {
            use std::os::unix::fs::MetadataExt;
            if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
                return Err(CyroWallError::SandboxViolation(
                    "entropy sampler detected TOCTOU (dev, ino) change".to_owned(),
                ));
            }
            Some((opened_meta.dev(), opened_meta.ino()))
        };
        #[cfg(not(unix))]
        let file_key = None;

        let cap = self.config.max_sample_bytes_per_file;
        let mut buf = vec![0u8; cap];
        let total_read = if file_len <= cap as u64 {
            read_up_to(&mut file, &mut buf)?
        } else {
            // Sample first half (preserves magic bytes) + last half (catches tail-only encryption)
            let head_cap = cap / 2;
            let tail_cap = cap - head_cap;
            let n1 = read_up_to(&mut file, &mut buf[..head_cap])?;
            let tail_offset = file_len.saturating_sub(tail_cap as u64);
            file.seek(SeekFrom::Start(tail_offset))?;
            let n2 = read_up_to(&mut file, &mut buf[n1..n1 + tail_cap])?;
            n1 + n2
        };

        let ext = path.extension().and_then(|s| s.to_str());
        let outcome = self.analyze_bytes(file_key, &buf[..total_read], ext, now_monotonic_ns);
        // Zero transient buffer before drop (`DH-01`).
        buf.fill(0);
        Ok(outcome)
    }

    fn maybe_roll_budget_window(&mut self, now_monotonic_ns: u64) {
        if self.window_start_ns == 0
            || now_monotonic_ns.saturating_sub(self.window_start_ns) >= self.window_ns
        {
            self.window_start_ns = now_monotonic_ns;
            self.window_samples_used = 0;
            self.window_bytes_used = 0;
        }
    }

    fn insert_baseline(&mut self, key: (u64, u64), sample: BaselineSample) {
        let cap = self.config.max_baseline_entries.max(16);
        if !self.baselines.contains_key(&key)
            && self.baselines.len() >= cap
            && let Some(oldest) = self
                .baselines
                .iter()
                .min_by_key(|(_, v)| v.last_seen_ns)
                .map(|(&k, _)| k)
        {
            self.baselines.remove(&oldest);
            self.stats.baseline_evictions = self.stats.baseline_evictions.saturating_add(1);
        }
        self.baselines.insert(key, sample);
    }

    pub fn baseline_len(&self) -> usize {
        self.baselines.len()
    }

    pub const fn stats(&self) -> EntropySamplerStats {
        self.stats
    }
}

fn read_up_to<R: Read>(reader: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut offset = 0;
    while offset < dst.len() {
        let n = reader.read(&mut dst[offset..])?;
        if n == 0 {
            break;
        }
        offset += n;
    }
    Ok(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deterministic_pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            // xorshift64*
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let v = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
            out.push((v >> 56) as u8);
        }
        out
    }

    #[test]
    fn distinguishes_compressed_archives_and_media_from_opaque_encrypted_bytes() {
        let mut sampler = EntropySampler::new(EntropyBudgetConfig::default(), 30_000_000_000);

        // Simulated ZSTD compressed file: valid magic + high-entropy body
        let mut zstd_payload = vec![0x28, 0xb5, 0x2f, 0xfd];
        zstd_payload.extend_from_slice(&deterministic_pseudo_random(4092, 11));
        let SampleOutcome::Sampled(obs_zstd) =
            sampler.analyze_bytes(Some((1, 10)), &zstd_payload, Some("zst"), 1_000)
        else {
            panic!("expected sampled");
        };
        assert_eq!(
            obs_zstd.file_type,
            FileTypeClass::InherentlyCompressedArchive
        );
        assert!(obs_zstd.is_benign_high_entropy);
        assert!(!obs_zstd.is_suspicious_high_entropy);

        // Simulated PNG image: valid PNG header + high-entropy body
        let mut png_payload = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png_payload.extend_from_slice(&deterministic_pseudo_random(4088, 22));
        let SampleOutcome::Sampled(obs_png) =
            sampler.analyze_bytes(Some((1, 11)), &png_payload, Some("png"), 2_000)
        else {
            panic!("expected sampled");
        };
        assert_eq!(obs_png.file_type, FileTypeClass::InherentlyCompressedMedia);
        assert!(obs_png.is_benign_high_entropy);
        assert!(!obs_png.is_suspicious_high_entropy);

        // Simulated plaintext document overwritten with opaque high-entropy bytes
        let text = b"Quarterly engineering notes and design review text repeated.\n".repeat(40);
        let SampleOutcome::Sampled(obs_before) =
            sampler.analyze_bytes(Some((1, 12)), &text, Some("txt"), 3_000)
        else {
            panic!("expected sampled");
        };
        assert_eq!(obs_before.file_type, FileTypeClass::PlainTextStructured);
        assert!(!obs_before.is_suspicious_high_entropy);

        let opaque = deterministic_pseudo_random(4096, 33);
        let SampleOutcome::Sampled(obs_after) =
            sampler.analyze_bytes(Some((1, 12)), &opaque, Some("txt"), 4_000)
        else {
            panic!("expected sampled");
        };
        assert_eq!(obs_after.file_type, FileTypeClass::UnknownOpaque);
        assert!(obs_after.is_suspicious_high_entropy);
        assert!(obs_after.magic_destroyed);
        assert!(obs_after.delta_mbits.unwrap_or(0) >= 2000);
    }

    #[test]
    fn enforces_sample_count_byte_and_baseline_budgets() {
        let cfg = EntropyBudgetConfig {
            enabled: true,
            max_sample_bytes_per_file: 1024,
            max_samples_per_window: 2,
            max_total_bytes_per_window: 2048,
            max_baseline_entries: 16,
            high_entropy_threshold_mbits: 7500,
            entropy_delta_threshold_mbits: 1800,
        };
        let mut sampler = EntropySampler::new(cfg, 10_000_000_000);
        let data = deterministic_pseudo_random(8192, 99);

        let SampleOutcome::Sampled(o1) = sampler.analyze_bytes(Some((1, 1)), &data, None, 1_000)
        else {
            panic!("expected first sample");
        };
        // Truncated strictly to max_sample_bytes_per_file (never reads full 8192 bytes)
        assert_eq!(o1.bytes_sampled, 1024);
        assert!(matches!(
            sampler.analyze_bytes(Some((1, 2)), &data, None, 2_000),
            SampleOutcome::Sampled(_)
        ));
        // Third sample in same window hits budget cap
        assert_eq!(
            sampler.analyze_bytes(Some((1, 3)), &data, None, 3_000),
            SampleOutcome::BudgetExhausted
        );
        assert_eq!(sampler.stats().samples_budget_skipped, 1);

        // Next monotonic window resets budget
        assert!(matches!(
            sampler.analyze_bytes(Some((1, 4)), &data, None, 12_000_000_000),
            SampleOutcome::Sampled(_)
        ));
    }
}
