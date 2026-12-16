//! Fixed-size, versioned binary ABI shared with `bpf/cyrowall_abi.h` (`ADR-002`, `ADR-009`).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`): decoding and encoding operate explicitly on
//! fixed-size little-endian byte slices with strict bounds, version, and sanitization checks.

use cyrowall_events::sanitize_untrusted_text;
use serde::{Deserialize, Serialize};

use crate::ebpf::config::{EbpfTelemetryConfig, MAX_EBPF_CGROUP_FILTERS};
use crate::error::CyroWallError;

/// Current binary ring-buffer ABI version (mirrors `CYROWALL_EBPF_ABI_VERSION`).
pub const EBPF_ABI_VERSION: u16 = 1;

/// Exact size of `struct cyrowall_ebpf_event_v1` in bytes (mirrors `CYROWALL_EBPF_RECORD_SIZE`).
pub const EBPF_RECORD_SIZE_V1: usize = 96;

/// Exact size of `struct cyrowall_bpf_filter_cfg` in bytes.
pub const EBPF_FILTER_CFG_SIZE_V1: usize = 104;

/// Length of kernel `comm` buffer in bytes.
pub const EBPF_COMM_LEN: usize = 16;

/// Length of bounded path hint buffer in bytes.
pub const EBPF_PATH_HINT_LEN: usize = 16;

/// Event flag bits matching `bpf/cyrowall_abi.h`.
pub const EBPF_FLAG_ARGV_SUMMARY_PRESENT: u32 = 1 << 0;
pub const EBPF_FLAG_NET_CONNECT_PRESENT: u32 = 1 << 1;
pub const EBPF_FLAG_WRITE_INTENT: u32 = 1 << 2;
pub const EBPF_FLAG_PATH_PREFIX_MATCHED: u32 = 1 << 3;
pub const EBPF_FLAG_HINT_TRUNCATED: u32 = 1 << 4;

/// Hook/filter enable bits matching `struct cyrowall_bpf_filter_cfg.enable_flags`.
pub const EBPF_CFG_ENABLE_RENAME: u32 = 1 << 0;
pub const EBPF_CFG_ENABLE_OPEN_WRITE: u32 = 1 << 1;
pub const EBPF_CFG_ENABLE_EXEC_ARGV: u32 = 1 << 2;
pub const EBPF_CFG_ENABLE_NET_CONNECT: u32 = 1 << 3;
pub const EBPF_CFG_EXCLUDE_CGROUPS: u32 = 1 << 4;

/// Canonical eBPF telemetry event kinds (`bpf/cyrowall_abi.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u16)]
pub enum EbpfEventKind {
    ProcessFork = 1,
    ProcessExec = 2,
    ProcessExit = 3,
    FileRename = 4,
    FileOpenWrite = 5,
    NetConnect = 6,
}

impl EbpfEventKind {
    /// Decodes a raw `u16` kind tag from the BPF ring buffer.
    pub const fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::ProcessFork),
            2 => Some(Self::ProcessExec),
            3 => Some(Self::ProcessExit),
            4 => Some(Self::FileRename),
            5 => Some(Self::FileOpenWrite),
            6 => Some(Self::NetConnect),
            _ => None,
        }
    }
}

/// Exact in-memory Rust mirror of C `struct cyrowall_ebpf_event_v1` (96 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct RawEbpfRecordV1 {
    pub abi_version: u16,
    pub kind: u16,
    pub flags: u32,
    pub ts_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub pid_ns_inum: u32,
    pub cgroup_id: u64,
    pub aux_u64_a: u64,
    pub aux_u32_a: u32,
    pub aux_u32_b: u32,
    pub comm: [u8; EBPF_COMM_LEN],
    pub path_hint: [u8; EBPF_PATH_HINT_LEN],
}

impl RawEbpfRecordV1 {
    /// Encodes this fixed-size record into its exact 96-byte little-endian wire layout.
    pub fn to_le_bytes(&self) -> [u8; EBPF_RECORD_SIZE_V1] {
        let mut out = [0u8; EBPF_RECORD_SIZE_V1];
        out[0..2].copy_from_slice(&self.abi_version.to_le_bytes());
        out[2..4].copy_from_slice(&self.kind.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.ts_ns.to_le_bytes());
        out[16..20].copy_from_slice(&self.pid.to_le_bytes());
        out[20..24].copy_from_slice(&self.tgid.to_le_bytes());
        out[24..28].copy_from_slice(&self.ppid.to_le_bytes());
        out[28..32].copy_from_slice(&self.uid.to_le_bytes());
        out[32..36].copy_from_slice(&self.gid.to_le_bytes());
        out[36..40].copy_from_slice(&self.pid_ns_inum.to_le_bytes());
        out[40..48].copy_from_slice(&self.cgroup_id.to_le_bytes());
        out[48..56].copy_from_slice(&self.aux_u64_a.to_le_bytes());
        out[56..60].copy_from_slice(&self.aux_u32_a.to_le_bytes());
        out[60..64].copy_from_slice(&self.aux_u32_b.to_le_bytes());
        out[64..80].copy_from_slice(&self.comm);
        out[80..96].copy_from_slice(&self.path_hint);
        out
    }
}

/// Optional fixed-size `exec` argv summary (`ADR-012`: never carries raw argv bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecArgvSummary {
    pub argv_total_len: u32,
    pub argv_count: u32,
    pub argv_hash_64: u64,
    pub prefix_truncated: bool,
}

/// Optional fixed-size network `connect` metadata (`ADR-012`: never carries payloads or hostnames).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetConnectMetadata {
    pub address_family: u32,
    pub dest_port: u16,
    pub dest_ip_hash_64: u64,
}

/// Validated, sanitized userspace representation of a single BPF ring-buffer event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEbpfRecord {
    pub abi_version: u16,
    pub kind: EbpfEventKind,
    pub flags: u32,
    pub monotonic_ns: u64,
    pub tid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub pid_ns_inum: u32,
    pub cgroup_id: u64,
    pub aux_u64_a: u64,
    pub aux_u32_a: u32,
    pub aux_u32_b: u32,
    /// Untrusted `comm` sanitized against control characters / ANSI escapes.
    pub sanitized_comm: String,
    /// Optional bounded basename/prefix hint (sanitized, `<= 15` chars; never full path).
    pub sanitized_path_hint: Option<String>,
    /// Populated only on `ProcessExec` when opt-in `enable_exec_argv_summary` is set.
    pub exec_argv_summary: Option<ExecArgvSummary>,
    /// Populated only on `NetConnect` when opt-in `enable_net_connect_metadata` is set.
    pub net_connect: Option<NetConnectMetadata>,
}

/// Parses and validates a fixed-size 96-byte ring-buffer payload from `bpf/cyrowall_telemetry.bpf.c`.
///
/// Rejects truncated/oversized buffers, unknown ABI versions, and unknown event kinds.
/// Never panics on arbitrary fuzz inputs.
pub fn parse_raw_ebpf_record(bytes: &[u8]) -> Result<ParsedEbpfRecord, CyroWallError> {
    if bytes.len() != EBPF_RECORD_SIZE_V1 {
        return Err(CyroWallError::EventInvalid(
            cyrowall_events::EventError::ValidationFailed {
                field: "ebpf_record",
                reason: "payload size does not match fixed 96-byte v1 ABI",
            },
        ));
    }

    let abi_version = read_u16_le(bytes, 0)?;
    if abi_version != EBPF_ABI_VERSION {
        return Err(CyroWallError::EventInvalid(
            cyrowall_events::EventError::UnsupportedSchemaVersion {
                found: abi_version,
                expected: EBPF_ABI_VERSION,
            },
        ));
    }

    let raw_kind = read_u16_le(bytes, 2)?;
    let kind = EbpfEventKind::from_raw(raw_kind).ok_or(CyroWallError::EventInvalid(
        cyrowall_events::EventError::ValidationFailed {
            field: "ebpf_record.kind",
            reason: "unknown eBPF telemetry event kind",
        },
    ))?;

    let flags = read_u32_le(bytes, 4)?;
    let monotonic_ns = read_u64_le(bytes, 8)?;
    let tid = read_u32_le(bytes, 16)?;
    let tgid = read_u32_le(bytes, 20)?;
    let ppid = read_u32_le(bytes, 24)?;
    let uid = read_u32_le(bytes, 28)?;
    let gid = read_u32_le(bytes, 32)?;
    let pid_ns_inum = read_u32_le(bytes, 36)?;
    let cgroup_id = read_u64_le(bytes, 40)?;
    let aux_u64_a = read_u64_le(bytes, 48)?;
    let aux_u32_a = read_u32_le(bytes, 56)?;
    let aux_u32_b = read_u32_le(bytes, 60)?;

    let comm_slice = bytes.get(64..80).ok_or(CyroWallError::EventInvalid(
        cyrowall_events::EventError::ValidationFailed {
            field: "ebpf_record.comm",
            reason: "truncated comm field",
        },
    ))?;
    let path_slice = bytes.get(80..96).ok_or(CyroWallError::EventInvalid(
        cyrowall_events::EventError::ValidationFailed {
            field: "ebpf_record.path_hint",
            reason: "truncated path_hint field",
        },
    ))?;

    let sanitized_comm = sanitize_c_string_bytes(comm_slice, EBPF_COMM_LEN);
    let hint_str = sanitize_c_string_bytes(path_slice, EBPF_PATH_HINT_LEN);
    let sanitized_path_hint = if hint_str.is_empty() {
        None
    } else {
        Some(hint_str)
    };

    let exec_argv_summary =
        if kind == EbpfEventKind::ProcessExec && (flags & EBPF_FLAG_ARGV_SUMMARY_PRESENT) != 0 {
            Some(ExecArgvSummary {
                argv_total_len: aux_u32_a,
                argv_count: aux_u32_b,
                argv_hash_64: aux_u64_a,
                prefix_truncated: (flags & EBPF_FLAG_HINT_TRUNCATED) != 0,
            })
        } else {
            None
        };

    let net_connect =
        if kind == EbpfEventKind::NetConnect && (flags & EBPF_FLAG_NET_CONNECT_PRESENT) != 0 {
            Some(NetConnectMetadata {
                address_family: aux_u32_a,
                dest_port: (aux_u32_b & 0xFFFF) as u16,
                dest_ip_hash_64: aux_u64_a,
            })
        } else {
            None
        };

    Ok(ParsedEbpfRecord {
        abi_version,
        kind,
        flags,
        monotonic_ns,
        tid,
        tgid,
        ppid,
        uid,
        gid,
        pid_ns_inum,
        cgroup_id,
        aux_u64_a,
        aux_u32_a,
        aux_u32_b,
        sanitized_comm,
        sanitized_path_hint,
        exec_argv_summary,
        net_connect,
    })
}

/// Kernel volume-filter map payload mirroring C `struct cyrowall_bpf_filter_cfg` (104 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct EbpfVolumeFilterConfig {
    pub abi_version: u32,
    pub enable_flags: u32,
    pub exclude_self_tgid: u32,
    pub filter_pid_ns_inum: u32,
    pub cgroup_filter_count: u32,
    pub path_prefix_len: u32,
    pub cgroup_ids: [u64; MAX_EBPF_CGROUP_FILTERS],
    pub path_prefix: [u8; EBPF_PATH_HINT_LEN],
}

impl EbpfVolumeFilterConfig {
    /// Builds the fixed-size kernel volume filter configuration from validated userspace config.
    pub fn from_config(cfg: &EbpfTelemetryConfig, self_tgid: u32) -> Self {
        let mut enable_flags = 0u32;
        if cfg.enable_rename_hook {
            enable_flags |= EBPF_CFG_ENABLE_RENAME;
        }
        if cfg.enable_open_write_hook {
            enable_flags |= EBPF_CFG_ENABLE_OPEN_WRITE;
        }
        if cfg.enable_exec_argv_summary {
            enable_flags |= EBPF_CFG_ENABLE_EXEC_ARGV;
        }
        if cfg.enable_net_connect_metadata {
            enable_flags |= EBPF_CFG_ENABLE_NET_CONNECT;
        }
        if cfg.cgroup_filter_exclude_mode {
            enable_flags |= EBPF_CFG_EXCLUDE_CGROUPS;
        }

        let mut cgroup_ids = [0u64; MAX_EBPF_CGROUP_FILTERS];
        let count = cfg.filter_cgroup_ids.len().min(MAX_EBPF_CGROUP_FILTERS);
        cgroup_ids[..count].copy_from_slice(&cfg.filter_cgroup_ids[..count]);

        let mut path_prefix = [0u8; EBPF_PATH_HINT_LEN];
        let mut path_prefix_len = 0u32;
        if let Some(ref p) = cfg.filter_path_prefix {
            let bytes = p.as_bytes();
            let len = bytes.len().min(EBPF_PATH_HINT_LEN - 1);
            path_prefix[..len].copy_from_slice(&bytes[..len]);
            path_prefix_len = len as u32;
        }

        Self {
            abi_version: u32::from(EBPF_ABI_VERSION),
            enable_flags,
            exclude_self_tgid: if cfg.exclude_self_pid { self_tgid } else { 0 },
            filter_pid_ns_inum: cfg.filter_pid_ns_inum.unwrap_or(0),
            cgroup_filter_count: count as u32,
            path_prefix_len,
            cgroup_ids,
            path_prefix,
        }
    }

    /// Serializes into the exact 104-byte little-endian representation expected by `filter_cfg` map.
    pub fn to_le_bytes(&self) -> [u8; EBPF_FILTER_CFG_SIZE_V1] {
        let mut out = [0u8; EBPF_FILTER_CFG_SIZE_V1];
        out[0..4].copy_from_slice(&self.abi_version.to_le_bytes());
        out[4..8].copy_from_slice(&self.enable_flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.exclude_self_tgid.to_le_bytes());
        out[12..16].copy_from_slice(&self.filter_pid_ns_inum.to_le_bytes());
        out[16..20].copy_from_slice(&self.cgroup_filter_count.to_le_bytes());
        out[20..24].copy_from_slice(&self.path_prefix_len.to_le_bytes());
        for (idx, cid) in self.cgroup_ids.iter().enumerate() {
            let start = 24 + idx * 8;
            out[start..start + 8].copy_from_slice(&cid.to_le_bytes());
        }
        out[88..104].copy_from_slice(&self.path_prefix);
        out
    }
}

fn sanitize_c_string_bytes(raw: &[u8], max_len: usize) -> String {
    let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let lossy = String::from_utf8_lossy(&raw[..nul_pos]);
    sanitize_untrusted_text(&lossy, max_len)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, CyroWallError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(CyroWallError::EventInvalid(
            cyrowall_events::EventError::ValidationFailed {
                field: "ebpf_record",
                reason: "truncated u16",
            },
        ))?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| {
        CyroWallError::EventInvalid(cyrowall_events::EventError::ValidationFailed {
            field: "ebpf_record",
            reason: "invalid u16 slice",
        })
    })?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, CyroWallError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(CyroWallError::EventInvalid(
            cyrowall_events::EventError::ValidationFailed {
                field: "ebpf_record",
                reason: "truncated u32",
            },
        ))?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| {
        CyroWallError::EventInvalid(cyrowall_events::EventError::ValidationFailed {
            field: "ebpf_record",
            reason: "invalid u32 slice",
        })
    })?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, CyroWallError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(CyroWallError::EventInvalid(
            cyrowall_events::EventError::ValidationFailed {
                field: "ebpf_record",
                reason: "truncated u64",
            },
        ))?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| {
        CyroWallError::EventInvalid(cyrowall_events::EventError::ValidationFailed {
            field: "ebpf_record",
            reason: "invalid u64 slice",
        })
    })?;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_struct_sizes_match_c_header_exactly() {
        assert_eq!(std::mem::size_of::<RawEbpfRecordV1>(), EBPF_RECORD_SIZE_V1);
        assert_eq!(
            std::mem::size_of::<EbpfVolumeFilterConfig>(),
            EBPF_FILTER_CFG_SIZE_V1
        );
    }

    #[test]
    fn roundtrip_exec_and_connect_records_and_sanitize_comm() {
        let mut comm = [0u8; EBPF_COMM_LEN];
        comm[..9].copy_from_slice(b"evil\x1b[31m");
        let rec = RawEbpfRecordV1 {
            abi_version: EBPF_ABI_VERSION,
            kind: EbpfEventKind::ProcessExec as u16,
            flags: EBPF_FLAG_ARGV_SUMMARY_PRESENT | EBPF_FLAG_HINT_TRUNCATED,
            ts_ns: 9_876_543_210,
            pid: 1234,
            tgid: 1234,
            ppid: 1000,
            uid: 1000,
            gid: 1000,
            pid_ns_inum: 4026531836,
            cgroup_id: 777,
            aux_u64_a: 0xDEAD_BEEF_CAFE_BABE,
            aux_u32_a: 128,
            aux_u32_b: 4,
            comm,
            path_hint: [0u8; EBPF_PATH_HINT_LEN],
        };

        let bytes = rec.to_le_bytes();
        let parsed = parse_raw_ebpf_record(&bytes).expect("valid v1 exec record");
        assert_eq!(parsed.kind, EbpfEventKind::ProcessExec);
        assert_eq!(parsed.tgid, 1234);
        assert_eq!(parsed.ppid, 1000);
        assert!(!parsed.sanitized_comm.contains('\x1b'));
        let argv = parsed.exec_argv_summary.expect("argv summary");
        assert_eq!(argv.argv_total_len, 128);
        assert_eq!(argv.argv_count, 4);
        assert_eq!(argv.argv_hash_64, 0xDEAD_BEEF_CAFE_BABE);
        assert!(argv.prefix_truncated);
    }

    #[test]
    fn rejects_wrong_size_version_or_kind() {
        assert!(parse_raw_ebpf_record(&[0u8; 32]).is_err());

        let mut bad_ver = [0u8; EBPF_RECORD_SIZE_V1];
        bad_ver[0..2].copy_from_slice(&99u16.to_le_bytes());
        bad_ver[2..4].copy_from_slice(&1u16.to_le_bytes());
        assert!(parse_raw_ebpf_record(&bad_ver).is_err());

        let mut bad_kind = [0u8; EBPF_RECORD_SIZE_V1];
        bad_kind[0..2].copy_from_slice(&1u16.to_le_bytes());
        bad_kind[2..4].copy_from_slice(&99u16.to_le_bytes());
        assert!(parse_raw_ebpf_record(&bad_kind).is_err());
    }
}
