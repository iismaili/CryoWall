//! Linux `/proc` and timeout-bounded RPM package ownership collector for off-hot-path
//! source attribution (`Faz 06`, `SR-ATTR-01..04`, `ADR-011`).
//!
//! Never runs on the `fanotify` hot path. Reads strictly bounded `/proc/<pid>/*` metadata,
//! walks parent lineage up to `max_lineage_depth` (with cycle protection), and optionally
//! queries `rpm -qf` with a strict wall-clock timeout and zero shell invocation.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::attribution::{
    AttributionProvider, PackageOwnership, RawAttributionSnapshot, RawParentSnapshot,
};
use cyrowall_events::{MAX_COMM_BYTES, MAX_PATH_BYTES, sanitize_untrusted_text};

use crate::fanotify::process_cache::{classify_namespace, parse_proc_status};

/// Maximum bytes read from `/proc/<pid>/cmdline` or `/proc/<pid>/environ` (`SR-DOS-01`).
pub const MAX_PROC_CMDLINE_READ_BYTES: usize = 8192;
pub const MAX_PROC_ENVIRON_READ_BYTES: usize = 32_768;
pub const MAX_CMDLINE_ARGS: usize = 32;

/// Parsed fields from `/proc/<pid>/stat` (`comm`, `ppid`, `start_time_ticks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProcStat {
    pub comm: String,
    pub ppid: u32,
    pub start_time_ticks: u64,
}

/// Safely parses `(comm, ppid, starttime)` from `/proc/<pid>/stat` even when `comm` contains
/// spaces, parentheses, or control characters (`rfind(')')`).
pub fn parse_proc_stat_full(stat_raw: &str) -> Option<ParsedProcStat> {
    let lparen = stat_raw.find('(')?;
    let rparen = stat_raw.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = sanitize_untrusted_text(&stat_raw[lparen + 1..rparen], MAX_COMM_BYTES);
    // Fields after ") " start at field 3 (state = index 0):
    // field 4 (ppid) = index 1; field 22 (starttime) = index 19.
    let rest = stat_raw.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let start_time_ticks = fields.nth(17)?.parse::<u64>().ok()?;
    Some(ParsedProcStat {
        comm,
        ppid,
        start_time_ticks,
    })
}

/// Safely parses NUL-delimited `/proc/<pid>/cmdline` bytes into bounded sanitized arguments.
pub fn parse_proc_cmdline(raw: &[u8]) -> Vec<String> {
    let slice = &raw[..raw.len().min(MAX_PROC_CMDLINE_READ_BYTES)];
    let mut out = Vec::new();
    for part in slice.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(part);
        out.push(sanitize_untrusted_text(&text, MAX_PATH_BYTES));
        if out.len() >= MAX_CMDLINE_ARGS {
            break;
        }
    }
    out
}

/// Checks NUL-delimited `/proc/<pid>/environ` bytes for a non-empty `LD_PRELOAD=` variable
/// without retaining or returning any environment secret values (`SR-ATTR-04`, `DH-04`).
pub fn detect_ld_preload_in_environ(raw: &[u8]) -> bool {
    let slice = &raw[..raw.len().min(MAX_PROC_ENVIRON_READ_BYTES)];
    for entry in slice.split(|&b| b == 0) {
        if let Some(val) = entry.strip_prefix(b"LD_PRELOAD=")
            && !val.is_empty()
        {
            return true;
        }
    }
    false
}

/// Parses `/proc/<pid>/sessionid`, mapping Linux unset sentinel `u32::MAX` (`4294967295`) to `None`.
pub fn parse_proc_sessionid(raw: &str) -> Option<u32> {
    let id = raw.trim().parse::<u32>().ok()?;
    if id == u32::MAX { None } else { Some(id) }
}

/// Real Linux `/proc` + timeout-bounded `rpm` attribution collector.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxProcAttributionProvider;

impl AttributionProvider for LinuxProcAttributionProvider {
    fn inspect_process(&self, pid: u32, max_lineage_depth: u8) -> Option<RawAttributionSnapshot> {
        if pid == 0 {
            return None;
        }
        let proc_dir = format!("/proc/{pid}");
        let stat_raw = fs::read_to_string(format!("{proc_dir}/stat")).ok()?;
        let parsed_stat = parse_proc_stat_full(&stat_raw)?;

        let status_raw = fs::read_to_string(format!("{proc_dir}/status")).ok()?;
        let (uid, gid, nspid_depth) = parse_proc_status(&status_raw)?;

        let cgroup_raw = fs::read_to_string(format!("{proc_dir}/cgroup")).ok();
        let namespace_isolation =
            classify_namespace(nspid_depth, cgroup_raw.as_deref().unwrap_or_default());

        let session_id = fs::read_to_string(format!("{proc_dir}/sessionid"))
            .ok()
            .and_then(|s| parse_proc_sessionid(&s));

        let (exe_path, exe_deleted, exe_memfd) = inspect_exe_link(&format!("{proc_dir}/exe"));

        let (exe_dev_ino, exe_mtime_ns, exe_size_bytes) = if !exe_deleted && !exe_memfd {
            exe_path
                .as_deref()
                .and_then(read_regular_exe_metadata)
                .unwrap_or((None, None, None))
        } else {
            (None, None, None)
        };

        let cmdline_bytes =
            read_file_bounded(&format!("{proc_dir}/cmdline"), MAX_PROC_CMDLINE_READ_BYTES)
                .unwrap_or_default();
        let cmdline_args = parse_proc_cmdline(&cmdline_bytes);

        let environ_bytes =
            read_file_bounded(&format!("{proc_dir}/environ"), MAX_PROC_ENVIRON_READ_BYTES)
                .unwrap_or_default();
        let ld_preload_present = detect_ld_preload_in_environ(&environ_bytes);

        let cwd = fs::read_link(format!("{proc_dir}/cwd")).ok();

        let (parents, lineage_truncated) = collect_parent_lineage(
            pid,
            parsed_stat.ppid,
            parsed_stat.start_time_ticks,
            usize::from(max_lineage_depth),
        );

        Some(RawAttributionSnapshot {
            live_pid: pid,
            live_start_time_ticks: Some(parsed_stat.start_time_ticks),
            live_uid: Some(uid),
            live_gid: Some(gid),
            live_comm: Some(parsed_stat.comm),
            exe_path,
            exe_deleted,
            exe_memfd,
            exe_dev_ino,
            exe_mtime_ns,
            exe_size_bytes,
            precomputed_exe_sha256: None,
            cmdline_args,
            cwd,
            cgroup_raw,
            session_id,
            nspid_depth,
            namespace_isolation,
            ld_preload_present,
            parents,
            lineage_truncated,
        })
    }

    fn query_package_owner(&self, exe_path: &Path, timeout_ms: u64) -> PackageOwnership {
        if !exe_path.is_absolute() {
            return PackageOwnership::Unavailable;
        }
        // Invoke absolute `/usr/bin/rpm` directly (never shell, never untrusted `$PATH`).
        let rpm_bin = Path::new("/usr/bin/rpm");
        if !rpm_bin.is_file() {
            return PackageOwnership::Unavailable;
        }
        let Ok(mut child) = Command::new(rpm_bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .arg("-qf")
            .arg("--qf")
            .arg("%{NAME}-%{VERSION}-%{RELEASE}\n")
            .arg("--")
            .arg(exe_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return PackageOwnership::Unavailable;
        };

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(50, 1000));
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return PackageOwnership::Unpackaged;
                    }
                    let mut buf = Vec::new();
                    if let Some(stdout) = child.stdout.take() {
                        let _ = stdout.take(256).read_to_end(&mut buf);
                    }
                    let pkg = sanitize_untrusted_text(String::from_utf8_lossy(&buf).trim(), 128);
                    if pkg.is_empty() {
                        return PackageOwnership::Unpackaged;
                    }
                    return PackageOwnership::Packaged {
                        manager: "rpm".to_owned(),
                        package: pkg,
                    };
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return PackageOwnership::TimedOut;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return PackageOwnership::Unavailable,
            }
        }
    }
}

pub(crate) fn inspect_exe_link_public(link_path: &str) -> (Option<PathBuf>, bool, bool) {
    inspect_exe_link(link_path)
}

pub(crate) fn extract_systemd_unit_from_cgroup(cgroup_raw: &str) -> Option<String> {
    for line in cgroup_raw.lines() {
        let path = line.rsplit(':').next().unwrap_or(line).trim();
        for segment in path.split('/').rev() {
            if segment.ends_with(".service") || segment.ends_with(".scope") {
                return Some(sanitize_untrusted_text(segment, 128));
            }
        }
    }
    None
}

fn inspect_exe_link(link_path: &str) -> (Option<PathBuf>, bool, bool) {
    match fs::read_link(link_path) {
        Ok(p) => {
            let s = p.to_string_lossy();
            let memfd = s.starts_with("/memfd:") || s.starts_with("memfd:");
            let deleted = s.ends_with(" (deleted)") || memfd;
            (Some(p), deleted, memfd)
        }
        Err(_) => (None, false, false),
    }
}

#[allow(clippy::type_complexity)]
fn read_regular_exe_metadata(
    path: &Path,
) -> Option<(Option<(u64, u64)>, Option<i64>, Option<u64>)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((
            Some((meta.dev(), meta.ino())),
            Some(
                meta.mtime()
                    .saturating_mul(1_000_000_000)
                    .saturating_add(meta.mtime_nsec()),
            ),
            Some(meta.len()),
        ))
    }
    #[cfg(not(unix))]
    {
        Some((None, None, Some(meta.len())))
    }
}

fn read_file_bounded(path: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let _ = file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn collect_parent_lineage(
    start_pid: u32,
    first_ppid: u32,
    start_child_ticks: u64,
    max_depth: usize,
) -> (Vec<RawParentSnapshot>, bool) {
    let mut parents = Vec::with_capacity(max_depth);
    let mut visited = HashSet::with_capacity(max_depth + 1);
    visited.insert(start_pid);

    let mut current = first_ppid;
    let mut child_start_ticks = start_child_ticks;
    let mut truncated = false;

    while current > 0 && parents.len() < max_depth {
        if !visited.insert(current) {
            truncated = true;
            break;
        }
        let proc_dir = format!("/proc/{current}");
        let Ok(stat_raw) = fs::read_to_string(format!("{proc_dir}/stat")) else {
            truncated = true;
            break;
        };
        let Some(parsed) = parse_proc_stat_full(&stat_raw) else {
            truncated = true;
            break;
        };
        // Guard against parent PID reuse: a real ancestor cannot have started after its child.
        if parsed.start_time_ticks > child_start_ticks {
            truncated = true;
            break;
        }
        let uid = fs::read_to_string(format!("{proc_dir}/status"))
            .ok()
            .and_then(|s| parse_proc_status(&s))
            .map(|(u, _, _)| u);
        let (exe_path, exe_deleted, _) = inspect_exe_link(&format!("{proc_dir}/exe"));

        let next_ppid = parsed.ppid;
        child_start_ticks = parsed.start_time_ticks;
        parents.push(RawParentSnapshot {
            pid: current,
            ppid: Some(next_ppid),
            start_time_ticks: Some(parsed.start_time_ticks),
            uid,
            comm: Some(parsed.comm),
            exe_path,
            exe_deleted,
        });

        if current == 1 || next_ppid == 0 {
            break;
        }
        current = next_ppid;
    }

    (parents, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_full_cmdline_environ_and_sessionid() {
        let stat = "5123 (evil (name)) S 4000 5123 4000 0 -1 4194304 1 0 0 0 1 1 0 0 20 0 1 0 998877 100 10";
        let parsed = parse_proc_stat_full(stat).expect("valid stat");
        assert_eq!(parsed.comm, "evil (name)");
        assert_eq!(parsed.ppid, 4000);
        assert_eq!(parsed.start_time_ticks, 998_877);

        let cmd = parse_proc_cmdline(b"python3\0/tmp/script.py\0--token=secret123\0");
        assert_eq!(cmd, vec!["python3", "/tmp/script.py", "--token=secret123"]);

        assert!(detect_ld_preload_in_environ(
            b"HOME=/home/user\0LD_PRELOAD=/tmp/hook.so\0PATH=/usr/bin\0"
        ));
        assert!(!detect_ld_preload_in_environ(
            b"HOME=/home/user\0LD_PRELOAD=\0PATH=/usr/bin\0"
        ));

        assert_eq!(parse_proc_sessionid("4294967295\n"), None);
        assert_eq!(parse_proc_sessionid("7\n"), Some(7));
    }

    #[test]
    fn inspects_current_process_via_procfs_safely() {
        let provider = LinuxProcAttributionProvider;
        let snap = provider
            .inspect_process(std::process::id(), 4)
            .expect("self procfs inspection");
        assert_eq!(snap.live_pid, std::process::id());
        assert!(snap.live_start_time_ticks.is_some());
        assert!(snap.exe_path.is_some());
        assert!(!snap.exe_memfd);
    }
}
