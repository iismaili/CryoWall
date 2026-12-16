//! Minimal audited dynamic `libbpf.so.1` CO-RE loader (`ADR-002`, `ADR-009`).
//!
//! Strictly gated behind `#[cfg(all(target_os = "linux", feature = "ebpf"))]`.
//! Dynamically binds system `libbpf.so.1` via `dlopen` so CyroWall adds zero third-party C/Rust
//! supply-chain crates, compiles cleanly offline on stable Rust, and guarantees RAII cleanup of
//! `ring_buffer`, every `bpf_link`, and `bpf_object` on `Drop` or any load/attach error.

#![cfg(all(target_os = "linux", feature = "ebpf"))]
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cyrowall_core::{EbpfTelemetryConfig, EbpfVolumeFilterConfig};

use super::compat::EbpfFallbackReason;
use super::elf_verify::{MAX_BPF_ELF_BYTES, VerifiedBpfElf, verify_bpf_elf_license_and_sections};
use super::{EbpfBackend, EbpfBackendPollResult};

#[repr(C)]
struct BpfObject {
    _private: [u8; 0],
}

#[repr(C)]
struct BpfProgram {
    _private: [u8; 0],
}

#[repr(C)]
struct BpfLink {
    _private: [u8; 0],
}

#[repr(C)]
struct BpfMap {
    _private: [u8; 0],
}

#[repr(C)]
struct RingBuffer {
    _private: [u8; 0],
}

type RingBufferSampleFn =
    unsafe extern "C" fn(ctx: *mut c_void, data: *mut c_void, size: libc::size_t) -> c_int;

type FnBpfObjectOpenMem =
    unsafe extern "C" fn(*const c_void, libc::size_t, *const c_void) -> *mut BpfObject;
type FnBpfObjectLoad = unsafe extern "C" fn(*mut BpfObject) -> c_int;
type FnBpfObjectClose = unsafe extern "C" fn(*mut BpfObject);
type FnBpfObjectFindMapByName =
    unsafe extern "C" fn(*const BpfObject, *const c_char) -> *mut BpfMap;
type FnBpfObjectFindProgramByName =
    unsafe extern "C" fn(*const BpfObject, *const c_char) -> *mut BpfProgram;
type FnBpfMapSetMaxEntries = unsafe extern "C" fn(*mut BpfMap, u32) -> c_int;
type FnBpfMapFd = unsafe extern "C" fn(*const BpfMap) -> c_int;
type FnBpfMapUpdateElem = unsafe extern "C" fn(c_int, *const c_void, *const c_void, u64) -> c_int;
type FnBpfMapLookupElem = unsafe extern "C" fn(c_int, *const c_void, *mut c_void) -> c_int;
type FnBpfProgramSetAutoload = unsafe extern "C" fn(*mut BpfProgram, bool) -> c_int;
type FnBpfProgramAttach = unsafe extern "C" fn(*const BpfProgram) -> *mut BpfLink;
type FnBpfLinkDestroy = unsafe extern "C" fn(*mut BpfLink) -> c_int;
type FnRingBufferNew = unsafe extern "C" fn(
    c_int,
    Option<RingBufferSampleFn>,
    *mut c_void,
    *const c_void,
) -> *mut RingBuffer;
type FnRingBufferPoll = unsafe extern "C" fn(*mut RingBuffer, c_int) -> c_int;
type FnRingBufferFree = unsafe extern "C" fn(*mut RingBuffer);
type FnLibbpfNumPossibleCpus = unsafe extern "C" fn() -> c_int;

struct LibbpfApi {
    handle: *mut c_void,
    object_open_mem: FnBpfObjectOpenMem,
    object_load: FnBpfObjectLoad,
    object_close: FnBpfObjectClose,
    find_map: FnBpfObjectFindMapByName,
    find_program: FnBpfObjectFindProgramByName,
    map_set_max_entries: FnBpfMapSetMaxEntries,
    map_fd: FnBpfMapFd,
    map_update_elem: FnBpfMapUpdateElem,
    map_lookup_elem: FnBpfMapLookupElem,
    program_set_autoload: FnBpfProgramSetAutoload,
    program_attach: FnBpfProgramAttach,
    link_destroy: FnBpfLinkDestroy,
    ring_buffer_new: FnRingBufferNew,
    ring_buffer_poll: FnRingBufferPoll,
    ring_buffer_free: FnRingBufferFree,
    num_possible_cpus: FnLibbpfNumPossibleCpus,
}

impl std::fmt::Debug for LibbpfApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LibbpfApi").finish_non_exhaustive()
    }
}

impl Drop for LibbpfApi {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `dlopen` and all libbpf objects using it
            // are destroyed before `LibbpfApi` drops.
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

impl LibbpfApi {
    fn load() -> Result<Self, EbpfFallbackReason> {
        let soname =
            CString::new("libbpf.so.1").map_err(|_| EbpfFallbackReason::LibbpfUnavailable {
                detail: "invalid soname".to_owned(),
            })?;
        // SAFETY: `soname` is a valid NUL-terminated static string.
        let handle = unsafe { libc::dlopen(soname.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let detail = last_dlerror();
            return Err(EbpfFallbackReason::LibbpfUnavailable { detail });
        }

        let load_sym = |name: &'static str| -> Result<*mut c_void, EbpfFallbackReason> {
            let cname = CString::new(name).map_err(|_| EbpfFallbackReason::LibbpfUnavailable {
                detail: format!("invalid symbol name {name}"),
            })?;
            // SAFETY: `handle` is valid and `cname` is NUL-terminated.
            let ptr = unsafe { libc::dlsym(handle, cname.as_ptr()) };
            if ptr.is_null() {
                Err(EbpfFallbackReason::LibbpfUnavailable {
                    detail: format!("missing libbpf symbol '{name}': {}", last_dlerror()),
                })
            } else {
                Ok(ptr)
            }
        };

        macro_rules! bind_fn {
            ($sym:expr, $ty:ty) => {{
                let ptr = match load_sym($sym) {
                    Ok(p) => p,
                    Err(e) => {
                        unsafe {
                            libc::dlclose(handle);
                        }
                        return Err(e);
                    }
                };
                // SAFETY: Symbol matches the documented stable `libbpf.so.1` C ABI signature.
                unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) }
            }};
        }

        Ok(Self {
            handle,
            object_open_mem: bind_fn!("bpf_object__open_mem", FnBpfObjectOpenMem),
            object_load: bind_fn!("bpf_object__load", FnBpfObjectLoad),
            object_close: bind_fn!("bpf_object__close", FnBpfObjectClose),
            find_map: bind_fn!("bpf_object__find_map_by_name", FnBpfObjectFindMapByName),
            find_program: bind_fn!(
                "bpf_object__find_program_by_name",
                FnBpfObjectFindProgramByName
            ),
            map_set_max_entries: bind_fn!("bpf_map__set_max_entries", FnBpfMapSetMaxEntries),
            map_fd: bind_fn!("bpf_map__fd", FnBpfMapFd),
            map_update_elem: bind_fn!("bpf_map_update_elem", FnBpfMapUpdateElem),
            map_lookup_elem: bind_fn!("bpf_map_lookup_elem", FnBpfMapLookupElem),
            program_set_autoload: bind_fn!("bpf_program__set_autoload", FnBpfProgramSetAutoload),
            program_attach: bind_fn!("bpf_program__attach", FnBpfProgramAttach),
            link_destroy: bind_fn!("bpf_link__destroy", FnBpfLinkDestroy),
            ring_buffer_new: bind_fn!("ring_buffer__new", FnRingBufferNew),
            ring_buffer_poll: bind_fn!("ring_buffer__poll", FnRingBufferPoll),
            ring_buffer_free: bind_fn!("ring_buffer__free", FnRingBufferFree),
            num_possible_cpus: bind_fn!("libbpf_num_possible_cpus", FnLibbpfNumPossibleCpus),
        })
    }
}

fn last_dlerror() -> String {
    // SAFETY: `dlerror` returns either NULL or a valid static NUL-terminated error string.
    let ptr = unsafe { libc::dlerror() };
    if ptr.is_null() {
        return "unknown dlopen error".to_owned();
    }
    // SAFETY: Non-null pointer returned by `dlerror`.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

/// Callback state passed into `ring_buffer__new` (owned exclusively inside `LibbpfCoreBackend`).
struct RingbufDrainContext {
    batch: Vec<Vec<u8>>,
    max_batch: usize,
}

unsafe extern "C" fn on_ringbuf_sample(
    ctx: *mut c_void,
    data: *mut c_void,
    size: libc::size_t,
) -> c_int {
    if ctx.is_null() || data.is_null() || size == 0 || size > 4096 {
        return 0;
    }
    // SAFETY: `ctx` points to a valid `RingbufDrainContext` owned by `LibbpfCoreBackend`
    // for the full duration of `ring_buffer__poll`.
    let drain = unsafe { &mut *(ctx.cast::<RingbufDrainContext>()) };
    if drain.batch.len() >= drain.max_batch {
        return 0;
    }
    // SAFETY: `data` is valid for `size` bytes during the libbpf sample callback.
    let slice = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size) };
    drain.batch.push(slice.to_vec());
    0
}

/// Live `libbpf CO-RE` eBPF telemetry backend with deterministic RAII teardown.
pub struct LibbpfCoreBackend {
    // Field drop order matters: ringbuf -> links -> object -> api (`dlclose`).
    ringbuf: *mut RingBuffer,
    links: Vec<*mut BpfLink>,
    obj: *mut BpfObject,
    drop_map_fd: c_int,
    filtered_map_fd: c_int,
    num_cpus: usize,
    drain_ctx: Box<RingbufDrainContext>,
    attached_hooks: Vec<String>,
    skipped_optional_hooks: Vec<String>,
    verified_elf: VerifiedBpfElf,
    api: LibbpfApi,
}

impl std::fmt::Debug for LibbpfCoreBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LibbpfCoreBackend")
            .field("attached_hooks", &self.attached_hooks)
            .field("skipped_optional_hooks", &self.skipped_optional_hooks)
            .field("verified_license", &self.verified_elf.license)
            .field("num_cpus", &self.num_cpus)
            .finish()
    }
}

impl Drop for LibbpfCoreBackend {
    fn drop(&mut self) {
        if !self.ringbuf.is_null() {
            // SAFETY: `ringbuf` was allocated by `ring_buffer__new`.
            unsafe {
                (self.api.ring_buffer_free)(self.ringbuf);
            }
            self.ringbuf = std::ptr::null_mut();
        }
        for link in self.links.drain(..) {
            if !link.is_null() {
                // SAFETY: `link` was returned by `bpf_program__attach`.
                unsafe {
                    let _ = (self.api.link_destroy)(link);
                }
            }
        }
        if !self.obj.is_null() {
            // SAFETY: `obj` was opened by `bpf_object__open_file`.
            unsafe {
                (self.api.object_close)(self.obj);
            }
            self.obj = std::ptr::null_mut();
        }
    }
}

impl LibbpfCoreBackend {
    /// Verifies the `.bpf.o` ELF/license (`ADR-009`), loads it via `libbpf.so.1`, populates
    /// the kernel volume-filter map, and attaches baseline + configured optional tracepoints.
    pub fn load_and_attach(
        config: &EbpfTelemetryConfig,
        self_tgid: u32,
    ) -> Result<Self, EbpfFallbackReason> {
        let obj_path = &config.bpf_object_path;
        let meta =
            fs::symlink_metadata(obj_path).map_err(|_| EbpfFallbackReason::BpfObjectMissing {
                path: obj_path.display().to_string(),
            })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(EbpfFallbackReason::InvalidBpfElfOrLicense {
                detail: "BPF object path must be a regular non-symlink file".to_owned(),
            });
        }
        if meta.size() as usize > MAX_BPF_ELF_BYTES {
            return Err(EbpfFallbackReason::InvalidBpfElfOrLicense {
                detail: "BPF object exceeds 4 MiB maximum size".to_owned(),
            });
        }
        let elf_bytes = fs::read(obj_path).map_err(|e| EbpfFallbackReason::BpfObjectMissing {
            path: format!("{} ({e})", obj_path.display()),
        })?;
        let verified_elf = verify_bpf_elf_license_and_sections(&elf_bytes).map_err(|e| {
            EbpfFallbackReason::InvalidBpfElfOrLicense {
                detail: e.to_string(),
            }
        })?;

        let api = LibbpfApi::load()?;

        // Load directly from the already-verified in-memory ELF slice via `bpf_object__open_mem`
        // to eliminate any TOCTOU swap window between ELF verification and libbpf loading.
        // SAFETY: `elf_bytes` is a valid, verified slice for `elf_bytes.len()` bytes.
        let obj = unsafe {
            (api.object_open_mem)(
                elf_bytes.as_ptr().cast::<c_void>(),
                elf_bytes.len(),
                std::ptr::null(),
            )
        };
        if is_libbpf_err_ptr(obj) {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL);
            return Err(EbpfFallbackReason::VerifierRejected {
                errno,
                summary: format!("bpf_object__open_mem failed for {}", obj_path.display()),
            });
        }

        // Guard ensures `bpf_object__close` runs if any setup step fails before Self is built.
        let mut backend = Self {
            ringbuf: std::ptr::null_mut(),
            links: Vec::new(),
            obj,
            drop_map_fd: -1,
            filtered_map_fd: -1,
            num_cpus: 1,
            drain_ctx: Box::new(RingbufDrainContext {
                batch: Vec::with_capacity(config.max_batch_events.min(256)),
                max_batch: config.max_batch_events,
            }),
            attached_hooks: Vec::new(),
            skipped_optional_hooks: Vec::new(),
            verified_elf,
            api,
        };

        // Configure ringbuf size before load (`BPF_MAP_TYPE_RINGBUF`).
        if let Some(events_map) = backend.find_map("events") {
            let rc = unsafe {
                (backend.api.map_set_max_entries)(events_map, config.ringbuf_bytes as u32)
            };
            if rc < 0 {
                return Err(EbpfFallbackReason::VerifierRejected {
                    errno: -rc,
                    summary: format!(
                        "bpf_map__set_max_entries(events, {}) failed",
                        config.ringbuf_bytes
                    ),
                });
            }
        }

        // Disable autoload for opt-in hooks not enabled in config.
        let optional_toggles = [
            ("handle_sys_enter_renameat2", config.enable_rename_hook),
            ("handle_sys_enter_openat2", config.enable_open_write_hook),
            (
                "handle_sys_enter_connect",
                config.enable_net_connect_metadata,
            ),
        ];
        for (prog_name, enabled) in optional_toggles {
            if let Some(prog) = backend.find_program(prog_name) {
                unsafe {
                    let _ = (backend.api.program_set_autoload)(prog, enabled);
                }
            }
        }

        // Load into kernel BPF verifier.
        let load_rc = unsafe { (backend.api.object_load)(backend.obj) };
        if load_rc < 0 {
            let errno = -load_rc;
            let summary = match errno {
                libc::EACCES => {
                    "kernel BPF verifier rejected program instructions or helper access".to_owned()
                }
                libc::EPERM => {
                    "permission denied by kernel capabilities, SELinux, or lockdown".to_owned()
                }
                libc::ENOMEM => "insufficient locked memory for BPF ring buffer".to_owned(),
                _ => format!("bpf_object__load failed with OS error {errno}"),
            };
            return Err(EbpfFallbackReason::VerifierRejected { errno, summary });
        }

        // Populate kernel volume-filter map (`filter_cfg`, key 0).
        if let Some(cfg_map) = backend.find_map("filter_cfg") {
            let fd = unsafe { (backend.api.map_fd)(cfg_map) };
            if fd >= 0 {
                let key: u32 = 0;
                let filter_cfg = EbpfVolumeFilterConfig::from_config(config, self_tgid);
                let raw_cfg = filter_cfg.to_le_bytes();
                let _ = unsafe {
                    (backend.api.map_update_elem)(
                        fd,
                        (&raw const key).cast::<c_void>(),
                        raw_cfg.as_ptr().cast::<c_void>(),
                        0,
                    )
                };
            }
        }

        backend.drop_map_fd = backend
            .find_map("drop_count")
            .map(|m| unsafe { (backend.api.map_fd)(m) })
            .unwrap_or(-1);
        backend.filtered_map_fd = backend
            .find_map("filtered_count")
            .map(|m| unsafe { (backend.api.map_fd)(m) })
            .unwrap_or(-1);

        let cpus = unsafe { (backend.api.num_possible_cpus)() };
        backend.num_cpus = if cpus > 0 { cpus as usize } else { 1 };

        // Create ringbuf consumer BEFORE attaching tracepoints so early events are not dropped.
        let events_fd = backend
            .find_map("events")
            .map(|m| unsafe { (backend.api.map_fd)(m) })
            .unwrap_or(-1);
        if events_fd < 0 {
            return Err(EbpfFallbackReason::VerifierRejected {
                errno: libc::EINVAL,
                summary: "loaded BPF object missing `events` ringbuf map".to_owned(),
            });
        }
        let ctx_ptr = (&raw mut *backend.drain_ctx).cast::<c_void>();
        let rb = unsafe {
            (backend.api.ring_buffer_new)(
                events_fd,
                Some(on_ringbuf_sample),
                ctx_ptr,
                std::ptr::null(),
            )
        };
        if is_libbpf_err_ptr(rb) {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM);
            return Err(EbpfFallbackReason::VerifierRejected {
                errno,
                summary: "ring_buffer__new failed".to_owned(),
            });
        }
        backend.ringbuf = rb;

        // Attach required baseline lifecycle tracepoints.
        const REQUIRED_PROGS: &[&str] = &[
            "handle_sched_process_fork",
            "handle_sched_process_exec",
            "handle_sched_process_exit",
        ];
        for &prog_name in REQUIRED_PROGS {
            let Some(prog) = backend.find_program(prog_name) else {
                return Err(EbpfFallbackReason::AttachFailed {
                    hook: prog_name.to_owned(),
                    errno: libc::ENOENT,
                    detail: "required baseline program missing in ELF".to_owned(),
                });
            };
            let link = unsafe { (backend.api.program_attach)(prog) };
            if is_libbpf_err_ptr(link) {
                let errno = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL);
                return Err(EbpfFallbackReason::AttachFailed {
                    hook: prog_name.to_owned(),
                    errno,
                    detail: "bpf_program__attach failed".to_owned(),
                });
            }
            backend.links.push(link);
            backend.attached_hooks.push(prog_name.to_owned());
        }

        // Attach enabled optional tracepoints gracefully (kernel absence -> skip with warning).
        for (prog_name, enabled) in optional_toggles {
            if !enabled {
                continue;
            }
            if let Some(prog) = backend.find_program(prog_name) {
                let link = unsafe { (backend.api.program_attach)(prog) };
                if is_libbpf_err_ptr(link) {
                    backend.skipped_optional_hooks.push(prog_name.to_owned());
                } else {
                    backend.links.push(link);
                    backend.attached_hooks.push(prog_name.to_owned());
                }
            }
        }

        Ok(backend)
    }

    fn find_map(&self, name: &str) -> Option<*mut BpfMap> {
        let cname = CString::new(name).ok()?;
        let ptr = unsafe { (self.api.find_map)(self.obj, cname.as_ptr()) };
        if ptr.is_null() { None } else { Some(ptr) }
    }

    fn find_program(&self, name: &str) -> Option<*mut BpfProgram> {
        let cname = CString::new(name).ok()?;
        let ptr = unsafe { (self.api.find_program)(self.obj, cname.as_ptr()) };
        if ptr.is_null() { None } else { Some(ptr) }
    }

    fn sum_percpu_u64(&self, map_fd: c_int) -> u64 {
        if map_fd < 0 || self.num_cpus == 0 {
            return 0;
        }
        let key: u32 = 0;
        let mut values = vec![0u64; self.num_cpus];
        let rc = unsafe {
            (self.api.map_lookup_elem)(
                map_fd,
                (&raw const key).cast::<c_void>(),
                values.as_mut_ptr().cast::<c_void>(),
            )
        };
        if rc == 0 {
            values.into_iter().fold(0u64, u64::saturating_add)
        } else {
            0
        }
    }
}

impl EbpfBackend for LibbpfCoreBackend {
    fn poll_raw_records(&mut self, timeout_ms: u32) -> EbpfBackendPollResult {
        self.drain_ctx.batch.clear();
        let timeout: c_int = timeout_ms.min(c_uint::MAX / 2) as c_int;
        let rc = unsafe { (self.api.ring_buffer_poll)(self.ringbuf, timeout) };
        let records = std::mem::take(&mut self.drain_ctx.batch);
        let kernel_drops_total = self.sum_percpu_u64(self.drop_map_fd);
        let kernel_filtered_total = self.sum_percpu_u64(self.filtered_map_fd);
        EbpfBackendPollResult {
            records,
            kernel_drops_total,
            kernel_filtered_total,
            poll_error_errno: if rc < 0 && -rc != libc::EINTR {
                Some(-rc)
            } else {
                None
            },
        }
    }

    fn attached_hooks(&self) -> &[String] {
        &self.attached_hooks
    }

    fn skipped_optional_hooks(&self) -> &[String] {
        &self.skipped_optional_hooks
    }

    fn verified_license(&self) -> &str {
        &self.verified_elf.license
    }

    fn detach_and_unload(&mut self) {
        if !self.ringbuf.is_null() {
            unsafe {
                (self.api.ring_buffer_free)(self.ringbuf);
            }
            self.ringbuf = std::ptr::null_mut();
        }
        for link in self.links.drain(..) {
            if !link.is_null() {
                unsafe {
                    let _ = (self.api.link_destroy)(link);
                }
            }
        }
        if !self.obj.is_null() {
            unsafe {
                (self.api.object_close)(self.obj);
            }
            self.obj = std::ptr::null_mut();
        }
        self.attached_hooks.clear();
    }
}

fn is_libbpf_err_ptr<T>(ptr: *mut T) -> bool {
    let addr = ptr as usize;
    addr == 0 || addr >= usize::MAX - 4095
}

/// Helper checking whether a `.bpf.o` path exists as a readable regular file.
pub fn bpf_object_exists(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false)
}
