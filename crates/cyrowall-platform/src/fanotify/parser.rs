//! 100% safe binary parser for Linux `fanotify` event buffers (`ADR-001`, `SR-FS-02`).
//!
//! Uses explicit little/native-endian slice decoding instead of raw pointer casts,
//! eliminating alignment UB and making the parser directly fuzzable with `cargo-fuzz`.

use cyrowall_events::EventKind;

/// Kernel ABI metadata version (`FANOTIFY_METADATA_VERSION` in `linux/fanotify.h`).
pub const FANOTIFY_METADATA_VERSION: u8 = 3;

/// Fixed byte length of `struct fanotify_event_metadata`.
pub const FAN_EVENT_METADATA_LEN: usize = 24;

/// Fixed byte length of `struct fanotify_event_info_header`.
pub const FAN_EVENT_INFO_HEADER_LEN: usize = 4;

/// Maximum single file handle payload accepted from a FID info record (`MAX_HANDLE_SZ = 128`).
pub const MAX_FILE_HANDLE_BYTES: usize = 128;

/// Maximum untrusted filename bytes copied from a `DFID_NAME` info record.
pub const MAX_DFID_NAME_BYTES: usize = 4096;

/// Event bitmasks mirroring `/usr/include/linux/fanotify.h`.
///
/// NOTE: `FAN_ACCESS` is NEVER included in directory/filesystem masks (`CURATED_NOTIFY_MASK_*`).
/// It is only used on targeted individual canary inode marks when `canary.alert_on_read == true`.
pub const FAN_ACCESS: u64 = 0x0000_0001;
pub const FAN_MODIFY: u64 = 0x0000_0002;
pub const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
pub const FAN_MOVED_FROM: u64 = 0x0000_0040;
pub const FAN_MOVED_TO: u64 = 0x0000_0080;
pub const FAN_CREATE: u64 = 0x0000_0100;
pub const FAN_DELETE: u64 = 0x0000_0200;
pub const FAN_DELETE_SELF: u64 = 0x0000_0400;
pub const FAN_MOVE_SELF: u64 = 0x0000_0800;
pub const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
pub const FAN_FS_ERROR: u64 = 0x0000_8000;
pub const FAN_OPEN_PERM: u64 = 0x0001_0000;
pub const FAN_ACCESS_PERM: u64 = 0x0002_0000;
pub const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
pub const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
pub const FAN_ONDIR: u64 = 0x4000_0000;

/// Bitmask of all synchronous permission events that MUST NEVER appear on a notify stream.
pub const ALL_PERMISSION_MASK: u64 = FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM;

/// Curated MVP observation event mask (`ADR-001`, Faz 02 PoC).
///
/// Deliberately excludes high-volume read-only masks (`FAN_ACCESS`, `FAN_OPEN`, `FAN_CLOSE_NOWRITE`).
pub const CURATED_NOTIFY_MASK_FILESYSTEM: u64 = FAN_CLOSE_WRITE
    | FAN_MODIFY
    | FAN_CREATE
    | FAN_DELETE
    | FAN_MOVED_FROM
    | FAN_MOVED_TO
    | FAN_ONDIR;

/// Curated MVP observation event mask for inode-level directory marks (includes `FAN_EVENT_ON_CHILD`).
pub const CURATED_NOTIFY_MASK_INODE: u64 = CURATED_NOTIFY_MASK_FILESYSTEM | FAN_EVENT_ON_CHILD;

/// Info record header types (`linux/fanotify.h`).
pub const FAN_EVENT_INFO_TYPE_FID: u8 = 1;
pub const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;
pub const FAN_EVENT_INFO_TYPE_DFID: u8 = 3;
pub const FAN_EVENT_INFO_TYPE_PIDFD: u8 = 4;
pub const FAN_EVENT_INFO_TYPE_ERROR: u8 = 5;
pub const FAN_EVENT_INFO_TYPE_OLD_DFID_NAME: u8 = 10;
pub const FAN_EVENT_INFO_TYPE_NEW_DFID_NAME: u8 = 12;

/// Sentinel fd values (`linux/fanotify.h`).
pub const FAN_NOFD: i32 = -1;
pub const FAN_NOPIDFD: i32 = -1;
pub const FAN_EPIDFD: i32 = -2;

/// Strips any synchronous permission bits from a notification event mask (`SR-FAIL-01`).
#[inline]
pub const fn sanitize_notify_mask(mask: u64) -> u64 {
    mask & !ALL_PERMISSION_MASK
}

/// Returns true if `mask` contains any synchronous permission event bit.
#[inline]
pub const fn contains_permission_bit(mask: u64) -> bool {
    (mask & ALL_PERMISSION_MASK) != 0
}

/// Fixed-capacity stack-allocated list of decoded [`EventKind`]s for a single coalesced `fanotify` record.
///
/// Avoids heap allocations on the hot path (`performance.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedKinds {
    items: [EventKind; 8],
    len: usize,
}

impl DecodedKinds {
    const fn empty() -> Self {
        Self {
            items: [EventKind::CloseWrite; 8],
            len: 0,
        }
    }

    fn push(&mut self, kind: EventKind) {
        if self.len < self.items.len() {
            self.items[self.len] = kind;
            self.len += 1;
        }
    }

    pub fn as_slice(&self) -> &[EventKind] {
        &self.items[..self.len]
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Decodes a `fanotify` event bitmask into one or more normalized [`EventKind`] values.
///
/// Because `fanotify` coalesces multiple mutations on the same inode into a single record
/// (e.g. `FAN_CREATE | FAN_MODIFY | FAN_CLOSE_WRITE`), every relevant bit is emitted in
/// deterministic order without allocating.
pub fn decode_event_kinds(mask: u64, allow_perm: bool) -> DecodedKinds {
    let mut out = DecodedKinds::empty();

    if (mask & FAN_Q_OVERFLOW) != 0 {
        out.push(EventKind::QueueOverflow);
        return out;
    }

    if allow_perm && (mask & FAN_OPEN_PERM) != 0 {
        out.push(EventKind::OpenPerm);
    }
    if (mask & FAN_CREATE) != 0 {
        out.push(EventKind::Create);
    }
    if (mask & FAN_MODIFY) != 0 {
        out.push(EventKind::Modify);
    }
    if (mask & FAN_CLOSE_WRITE) != 0 {
        out.push(EventKind::CloseWrite);
    }
    if (mask & FAN_MOVED_FROM) != 0 || (mask & FAN_MOVE_SELF) != 0 {
        out.push(EventKind::MovedFrom);
    }
    if (mask & FAN_MOVED_TO) != 0 {
        out.push(EventKind::MovedTo);
    }
    if (mask & FAN_DELETE) != 0 || (mask & FAN_DELETE_SELF) != 0 {
        out.push(EventKind::Delete);
    }
    if (mask & FAN_ACCESS) != 0 {
        out.push(EventKind::ReadAccess);
    }

    out
}

/// Parsed file-identifier (`FID` / `DFID` / `DFID_NAME`) record from a `fanotify` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFidInfo {
    pub info_type: u8,
    pub fsid: [i32; 2],
    pub handle_type: i32,
    pub handle_bytes: Vec<u8>,
    /// Raw untrusted filename bytes (without trailing NUL), present for `DFID_NAME` variants.
    pub untrusted_name: Option<Vec<u8>>,
}

impl ParsedFidInfo {
    /// Produces a deterministic 64-bit filesystem identifier from `fsid`.
    pub const fn fsid_u64(&self) -> u64 {
        ((self.fsid[0] as u32 as u64) << 32) | (self.fsid[1] as u32 as u64)
    }

    /// Produces a stable non-cryptographic 64-bit fingerprint of the opaque kernel file handle
    /// when a regular inode number is unavailable (e.g. `DFID_NAME` without `open_by_handle_at`).
    pub fn handle_fingerprint(&self) -> u64 {
        // FNV-1a 64-bit over fsid + handle_type + handle_bytes (deterministic across runs)
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.fsid_u64().to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in self.handle_type.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in &self.handle_bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    /// Produces a deterministic 64-bit entry fingerprint that distinguishes individual filenames
    /// within the same parent directory for `DFID_NAME` records (avoiding directory-handle
    /// collapse when `DetectionEngine::file_fingerprint` tracks distinct files).
    pub fn entry_fingerprint(&self) -> u64 {
        let mut h = self.handle_fingerprint();
        if let Some(ref name) = self.untrusted_name {
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0000_01b3);
            for &b in name {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        if h == 0 { 1 } else { h }
    }

    /// Produces a deterministic 64-bit fingerprint over `(handle_type, handle_bytes)` matching
    /// `name_to_handle_at(2)` output (`canary_probe.rs`) for O(1) FID matching.
    pub fn handle_only_fingerprint(&self) -> u64 {
        fingerprint_file_handle(self.handle_type, &self.handle_bytes)
    }
}

/// Deterministic FNV-1a 64-bit fingerprint over `(handle_type, handle_bytes)`.
pub fn fingerprint_file_handle(handle_type: i32, handle_bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in handle_type.to_le_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    for &b in handle_bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Event-time `pidfd` status reported in `FAN_EVENT_INFO_TYPE_PIDFD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedPidfd {
    /// Kernel attached a valid open pidfd (`>= 0`); caller MUST wrap/close it immediately.
    Fd(i32),
    /// Process had already exited when kernel prepared the event (`FAN_NOPIDFD`).
    ProcessExited,
    /// Kernel failed to allocate a pidfd (`FAN_EPIDFD`, e.g. EMFILE).
    AllocationFailed,
}

/// Single parsed `fanotify` event record (pure metadata, zero file contents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFanotifyRecord {
    pub mask: u64,
    pub raw_fd: i32,
    pub pid: i32,
    pub pidfd: Option<ParsedPidfd>,
    pub fid_info: Option<ParsedFidInfo>,
    pub fs_error: Option<(i32, u32)>,
}

/// Summary returned by [`parse_event_buffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseBatchResult {
    pub records: Vec<ParsedFanotifyRecord>,
    pub parse_errors: usize,
    pub bytes_consumed: usize,
}

/// Safely parses a raw byte slice returned by `read(fanotify_fd, ...)` into structured records.
///
/// Guarantees:
/// - Zero `unsafe` code, zero panics on any adversarial/truncated input.
/// - Validates `metadata_len`, `event_len`, `vers == FANOTIFY_METADATA_VERSION`, and bounds of
///   every trailing `fanotify_event_info_*` record.
/// - Caller is strictly responsible for closing every `raw_fd >= 0` and `ParsedPidfd::Fd(fd)`
///   returned in `records`.
pub fn parse_event_buffer(buf: &[u8]) -> ParseBatchResult {
    let mut records = Vec::new();
    let mut parse_errors = 0usize;
    let mut offset = 0usize;

    while buf.len().saturating_sub(offset) >= FAN_EVENT_METADATA_LEN {
        let slice = &buf[offset..];
        let event_len = read_u32_ne(slice, 0) as usize;
        let vers = slice[4];
        let metadata_len = read_u16_ne(slice, 6) as usize;
        let mask = read_u64_ne(slice, 8);
        let raw_fd = read_i32_ne(slice, 16);
        let pid = read_i32_ne(slice, 20);

        if event_len < FAN_EVENT_METADATA_LEN
            || event_len > slice.len()
            || metadata_len < FAN_EVENT_METADATA_LEN
            || metadata_len > event_len
        {
            parse_errors = parse_errors.saturating_add(1);
            break;
        }

        if vers != FANOTIFY_METADATA_VERSION {
            parse_errors = parse_errors.saturating_add(1);
            // Still record raw_fd so caller can close it safely if >= 0, or advance past record.
            if raw_fd >= 0 {
                records.push(ParsedFanotifyRecord {
                    mask: 0,
                    raw_fd,
                    pid: 0,
                    pidfd: None,
                    fid_info: None,
                    fs_error: None,
                });
            }
            offset = offset.saturating_add(event_len);
            continue;
        }

        let mut pidfd = None;
        let mut fid_info = None;
        let mut fs_error = None;

        // Parse trailing variable-length info records inside [metadata_len..event_len].
        let mut info_off = metadata_len;
        while event_len.saturating_sub(info_off) >= FAN_EVENT_INFO_HEADER_LEN {
            let info_slice = &slice[info_off..event_len];
            let info_type = info_slice[0];
            let info_len = read_u16_ne(info_slice, 2) as usize;

            if info_len < FAN_EVENT_INFO_HEADER_LEN || info_len > info_slice.len() {
                parse_errors = parse_errors.saturating_add(1);
                break;
            }

            let record_bytes = &info_slice[..info_len];
            match info_type {
                FAN_EVENT_INFO_TYPE_PIDFD => {
                    if record_bytes.len() >= 8 {
                        let fd_val = read_i32_ne(record_bytes, 4);
                        pidfd = Some(if fd_val >= 0 {
                            ParsedPidfd::Fd(fd_val)
                        } else if fd_val == FAN_EPIDFD {
                            ParsedPidfd::AllocationFailed
                        } else {
                            ParsedPidfd::ProcessExited
                        });
                    } else {
                        parse_errors = parse_errors.saturating_add(1);
                    }
                }
                FAN_EVENT_INFO_TYPE_FID
                | FAN_EVENT_INFO_TYPE_DFID
                | FAN_EVENT_INFO_TYPE_DFID_NAME
                | FAN_EVENT_INFO_TYPE_OLD_DFID_NAME
                | FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => {
                    if let Some(parsed) = parse_fid_info_record(info_type, record_bytes) {
                        // Prefer DFID_NAME / NEW_DFID_NAME over bare FID when multiple records exist.
                        let should_replace = fid_info.is_none()
                            || (parsed.untrusted_name.is_some()
                                && fid_info
                                    .as_ref()
                                    .is_none_or(|f: &ParsedFidInfo| f.untrusted_name.is_none()));
                        if should_replace {
                            fid_info = Some(parsed);
                        }
                    } else {
                        parse_errors = parse_errors.saturating_add(1);
                    }
                }
                FAN_EVENT_INFO_TYPE_ERROR => {
                    if record_bytes.len() >= 12 {
                        let err = read_i32_ne(record_bytes, 4);
                        let count = read_u32_ne(record_bytes, 8);
                        fs_error = Some((err, count));
                    } else {
                        parse_errors = parse_errors.saturating_add(1);
                    }
                }
                _ => {
                    // Forward-compatible: ignore unknown future kernel info types safely.
                }
            }

            info_off = info_off.saturating_add(info_len);
        }

        records.push(ParsedFanotifyRecord {
            mask,
            raw_fd,
            pid,
            pidfd,
            fid_info,
            fs_error,
        });

        offset = offset.saturating_add(event_len);
    }

    if offset < buf.len() && buf.len() - offset < FAN_EVENT_METADATA_LEN {
        parse_errors = parse_errors.saturating_add(1);
    }

    ParseBatchResult {
        records,
        parse_errors,
        bytes_consumed: offset,
    }
}

/// Parses `struct fanotify_event_info_fid` (`hdr[4] + fsid[8] + file_handle{handle_bytes:u32, handle_type:i32, f_handle[handle_bytes]} + optional NUL-terminated name`).
fn parse_fid_info_record(info_type: u8, bytes: &[u8]) -> Option<ParsedFidInfo> {
    // 4 (hdr) + 8 (__kernel_fsid_t) + 8 (handle_bytes + handle_type) = 20 bytes minimum
    if bytes.len() < 20 {
        return None;
    }
    let fsid0 = read_i32_ne(bytes, 4);
    let fsid1 = read_i32_ne(bytes, 8);
    let handle_len = read_u32_ne(bytes, 12) as usize;
    let handle_type = read_i32_ne(bytes, 16);

    if handle_len > MAX_FILE_HANDLE_BYTES {
        return None;
    }
    let handle_end = 20usize.checked_add(handle_len)?;
    if handle_end > bytes.len() {
        return None;
    }
    let handle_bytes = bytes[20..handle_end].to_vec();

    let has_name = matches!(
        info_type,
        FAN_EVENT_INFO_TYPE_DFID_NAME
            | FAN_EVENT_INFO_TYPE_OLD_DFID_NAME
            | FAN_EVENT_INFO_TYPE_NEW_DFID_NAME
    );

    let untrusted_name = if has_name && handle_end < bytes.len() {
        let tail = &bytes[handle_end..];
        let name_end = tail
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(tail.len())
            .min(MAX_DFID_NAME_BYTES);
        if name_end > 0 {
            Some(tail[..name_end].to_vec())
        } else {
            None
        }
    } else {
        None
    };

    Some(ParsedFidInfo {
        info_type,
        fsid: [fsid0, fsid1],
        handle_type,
        handle_bytes,
        untrusted_name,
    })
}

#[inline]
fn read_u16_ne(slice: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([slice[off], slice[off + 1]])
}

#[inline]
fn read_u32_ne(slice: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
}

#[inline]
fn read_i32_ne(slice: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
}

#[inline]
fn read_u64_ne(slice: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes([
        slice[off],
        slice[off + 1],
        slice[off + 2],
        slice[off + 3],
        slice[off + 4],
        slice[off + 5],
        slice[off + 6],
        slice[off + 7],
    ])
}

/// Helper for unit/integration tests and fuzzers to construct synthetic ABI-accurate `fanotify`
/// metadata records without `unsafe`.
pub fn encode_synthetic_record(
    mask: u64,
    fd: i32,
    pid: i32,
    pidfd: Option<i32>,
    dfid_name: Option<([i32; 2], &[u8], &[u8])>,
) -> Vec<u8> {
    let mut extras = Vec::new();

    if let Some(pfd) = pidfd {
        extras.push(FAN_EVENT_INFO_TYPE_PIDFD);
        extras.push(0u8);
        extras.extend_from_slice(&(8u16).to_ne_bytes());
        extras.extend_from_slice(&pfd.to_ne_bytes());
    }

    if let Some((fsid, handle, name)) = dfid_name {
        let unpadded = 20 + handle.len() + name.len() + 1;
        let padded = (unpadded + 7) & !7;
        extras.push(FAN_EVENT_INFO_TYPE_DFID_NAME);
        extras.push(0u8);
        extras.extend_from_slice(&(padded as u16).to_ne_bytes());
        extras.extend_from_slice(&fsid[0].to_ne_bytes());
        extras.extend_from_slice(&fsid[1].to_ne_bytes());
        extras.extend_from_slice(&(handle.len() as u32).to_ne_bytes());
        extras.extend_from_slice(&(1i32).to_ne_bytes());
        extras.extend_from_slice(handle);
        extras.extend_from_slice(name);
        extras.push(0u8);
        extras.resize(extras.len() + (padded - unpadded), 0u8);
    }

    let event_len = (FAN_EVENT_METADATA_LEN + extras.len()) as u32;
    let mut out = Vec::with_capacity(event_len as usize);
    out.extend_from_slice(&event_len.to_ne_bytes());
    out.push(FANOTIFY_METADATA_VERSION);
    out.push(0u8);
    out.extend_from_slice(&(FAN_EVENT_METADATA_LEN as u16).to_ne_bytes());
    out.extend_from_slice(&mask.to_ne_bytes());
    out.extend_from_slice(&fd.to_ne_bytes());
    out.extend_from_slice(&pid.to_ne_bytes());
    out.extend_from_slice(&extras);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coalesced_record_with_pidfd_and_dfid_name() {
        let bytes = encode_synthetic_record(
            FAN_CREATE | FAN_MODIFY | FAN_CLOSE_WRITE,
            FAN_NOFD,
            4242,
            Some(17),
            Some(([10, 20], b"\x01\x02\x03\x04", b"invoice.pdf")),
        );
        let batch = parse_event_buffer(&bytes);
        assert_eq!(batch.parse_errors, 0);
        assert_eq!(batch.records.len(), 1);
        let rec = &batch.records[0];
        assert_eq!(rec.pid, 4242);
        assert_eq!(rec.raw_fd, FAN_NOFD);
        assert_eq!(rec.pidfd, Some(ParsedPidfd::Fd(17)));
        let fid = rec.fid_info.as_ref().expect("fid info");
        assert_eq!(
            fid.untrusted_name.as_deref(),
            Some(b"invoice.pdf".as_slice())
        );

        let kinds = decode_event_kinds(rec.mask, false);
        assert_eq!(
            kinds.as_slice(),
            &[EventKind::Create, EventKind::Modify, EventKind::CloseWrite]
        );
    }

    #[test]
    fn notify_mask_sanitizer_strips_all_permission_bits() {
        let dirty =
            CURATED_NOTIFY_MASK_FILESYSTEM | FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM;
        let clean = sanitize_notify_mask(dirty);
        assert!(!contains_permission_bit(clean));
        assert_eq!(clean, CURATED_NOTIFY_MASK_FILESYSTEM);
    }

    #[test]
    fn dfid_entry_fingerprint_distinguishes_sibling_filenames() {
        let a = ParsedFidInfo {
            info_type: FAN_EVENT_INFO_TYPE_DFID_NAME,
            fsid: [10, 20],
            handle_type: 1,
            handle_bytes: vec![1, 2, 3, 4],
            untrusted_name: Some(b"doc_01.txt".to_vec()),
        };
        let b = ParsedFidInfo {
            untrusted_name: Some(b"doc_02.txt".to_vec()),
            ..a.clone()
        };
        let fid_no_name = ParsedFidInfo {
            info_type: FAN_EVENT_INFO_TYPE_FID,
            untrusted_name: None,
            ..a.clone()
        };

        assert_eq!(a.handle_fingerprint(), b.handle_fingerprint());
        assert_ne!(a.entry_fingerprint(), b.entry_fingerprint());
        assert_eq!(a.entry_fingerprint(), a.clone().entry_fingerprint());
        assert_eq!(
            fid_no_name.entry_fingerprint(),
            fid_no_name.handle_fingerprint()
        );
    }

    #[test]
    fn handles_corrupt_and_truncated_buffers_without_panicking() {
        for bad in [
            &b""[..],
            &b"\x01\x02\x03"[..],
            &[0xffu8; 24][..],
            &[0x00u8; 48][..],
            &[
                24, 0, 0, 0, 99, 0, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 1, 0, 0, 0,
            ][..],
        ] {
            let _ = parse_event_buffer(bad);
        }
    }
}
