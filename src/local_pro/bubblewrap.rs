//! Linux `bubblewrap` (`bwrap`) confinement plan + seccomp-BPF filter specification
//! and fail-closed preflight verification for `Hector Local Pro` (`LinuxBubblewrap`).
//!
//! Security properties:
//! - `--unshare-all` (isolates user, ipc, pid, network, uts, cgroup namespaces; never passes `--share-net`).
//! - `--die-with-parent` and `--new-session` (prevents TIOCSTI escape and enforces non-interactive execution).
//! - `--clearenv` with explicit `--setenv` ONLY from the Worker Zero-Secret allowlist.
//! - Read-only OS root bindings (`--ro-bind`), isolated `--tmpfs /tmp`, workspace bound to `/workspace`.
//! - `--seccomp <fd>` carrying a compiled classic BPF (`sock_filter`) syscall filter blocking escape & inbound syscalls.

use crate::local_pro::{
    config::{LocalProBackendV1, ValidatedLocalProConfig},
    confinement::BackendAvailabilityV1,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};

pub const DEFAULT_BWRAP_PATH: &str = "/usr/bin/bwrap";
pub const DEFAULT_SECCOMP_FD: u32 = 3;

// Classic BPF constants (`linux/filter.h` / `linux/seccomp.h`)
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM(1)
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

/// Supported Linux seccomp-BPF target architectures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxSeccompArch {
    X86_64,
    Aarch64,
}

impl LinuxSeccompArch {
    pub fn current_or_default() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::X86_64
        }
    }

    fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    fn denied_syscalls(self) -> &'static [(&'static str, u32)] {
        match self {
            Self::X86_64 => &[
                ("ptrace", 101),
                ("mount", 165),
                ("umount2", 166),
                ("pivot_root", 155),
                ("chroot", 161),
                ("reboot", 169),
                ("swapon", 167),
                ("swapoff", 168),
                ("init_module", 175),
                ("delete_module", 176),
                ("kexec_load", 246),
                ("setns", 308),
                ("unshare", 272),
                ("finit_module", 313),
                ("bpf", 321),
                ("listen", 50),
                ("accept", 43),
                ("accept4", 288),
            ],
            Self::Aarch64 => &[
                ("ptrace", 117),
                ("mount", 40),
                ("umount2", 39),
                ("pivot_root", 41),
                ("chroot", 51),
                ("reboot", 142),
                ("swapon", 224),
                ("swapoff", 225),
                ("init_module", 105),
                ("delete_module", 106),
                ("kexec_load", 104),
                ("setns", 268),
                ("unshare", 97),
                ("finit_module", 273),
                ("bpf", 280),
                ("listen", 201),
                ("accept", 202),
                ("accept4", 242),
            ],
        }
    }
}

/// Auditable seccomp-BPF filter specification passed to `bwrap --seccomp <fd>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompBpfFilterV1 {
    pub arch: LinuxSeccompArch,
    pub default_action: String,
    pub wrong_arch_action: String,
    pub denied_syscalls: Vec<String>,
    pub instruction_count: usize,
    pub program_bytes_len: usize,
    pub sha256: String,
    #[serde(skip)]
    pub bytecode: Vec<u8>,
}

/// Compile a real little-endian Linux `sock_filter` seccomp-BPF program.
pub fn build_seccomp_bpf_filter(arch: LinuxSeccompArch) -> SeccompBpfFilterV1 {
    let denied = arch.denied_syscalls();
    let mut insns: Vec<(u16, u8, u8, u32)> = Vec::with_capacity(denied.len() + 6);

    // 0: load seccomp_data.arch
    insns.push((BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH_OFFSET));
    // 1: if arch == expected, jump over KILL (jt=1, jf=0)
    insns.push((BPF_JMP_JEQ_K, 1, 0, arch.audit_arch()));
    // 2: kill process on mismatched architecture
    insns.push((BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));
    // 3: load seccomp_data.nr
    insns.push((BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR_OFFSET));

    // 4..4+N: if nr == denied_nr, jump to DENY_RET at index (4 + N + 1)
    let n = denied.len();
    for (idx, &(_, nr)) in denied.iter().enumerate() {
        // Jump offset from next instruction (4 + idx + 1) to DENY_RET (4 + n + 1):
        // delta = (4 + n + 1) - (4 + idx + 1) = n - idx
        let jt = (n - idx) as u8;
        insns.push((BPF_JMP_JEQ_K, jt, 0, nr));
    }

    // 4 + N: default allow
    insns.push((BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
    // 4 + N + 1: deny with EPERM
    insns.push((BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));

    let mut bytecode = Vec::with_capacity(insns.len() * 8);
    for (code, jt, jf, k) in &insns {
        bytecode.extend_from_slice(&code.to_le_bytes());
        bytecode.push(*jt);
        bytecode.push(*jf);
        bytecode.extend_from_slice(&k.to_le_bytes());
    }

    let sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&bytecode)));
    SeccompBpfFilterV1 {
        arch,
        default_action: "allow_confined_after_deny_list".to_owned(),
        wrong_arch_action: "kill_process".to_owned(),
        denied_syscalls: denied.iter().map(|(name, _)| (*name).to_owned()).collect(),
        instruction_count: insns.len(),
        program_bytes_len: bytecode.len(),
        sha256,
        bytecode,
    }
}

/// Complete hardened `bwrap` execution plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BubblewrapPlanV1 {
    pub bwrap_program: String,
    pub argv: Vec<String>,
    pub network_namespace_isolated: bool,
    pub seccomp_fd: u32,
    pub seccomp_filter: SeccompBpfFilterV1,
    pub mounted_local_proxy_sockets: Vec<String>,
}

/// Generate a strict Linux `bubblewrap` confinement plan.
pub fn generate_bubblewrap_plan(
    validated: &ValidatedLocalProConfig,
    child_env: &BTreeMap<String, String>,
    command: &[String],
) -> Result<BubblewrapPlanV1> {
    ensure!(!command.is_empty(), "command cannot be empty");

    let bw_opts = validated.config.bubblewrap.as_ref();
    let bwrap_program = bw_opts
        .and_then(|o| o.bwrap_program.as_ref())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| DEFAULT_BWRAP_PATH.to_owned());
    let seccomp_fd = bw_opts.map(|o| o.seccomp_fd).unwrap_or(DEFAULT_SECCOMP_FD);
    let seccomp_filter = build_seccomp_bpf_filter(LinuxSeccompArch::current_or_default());

    let mut argv = vec![
        "--unshare-all".to_owned(),
        "--die-with-parent".to_owned(),
        "--new-session".to_owned(),
        "--clearenv".to_owned(),
        "--hostname".to_owned(),
        "hector-local-pro".to_owned(),
        "--ro-bind".to_owned(),
        "/usr".to_owned(),
        "/usr".to_owned(),
        "--ro-bind".to_owned(),
        "/bin".to_owned(),
        "/bin".to_owned(),
        "--ro-bind-try".to_owned(),
        "/lib".to_owned(),
        "/lib".to_owned(),
        "--ro-bind-try".to_owned(),
        "/lib64".to_owned(),
        "/lib64".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
        "--bind".to_owned(),
        validated.workspace_root.to_string_lossy().into_owned(),
        "/workspace".to_owned(),
        "--chdir".to_owned(),
        "/workspace".to_owned(),
    ];

    let mut mounted_local_proxy_sockets = Vec::new();
    if let Some(relay_sock) = &validated.local_relay_socket {
        let host_sock = relay_sock.to_string_lossy().into_owned();
        let target_sock = "/run/hector-local-pro/hector-relay.sock".to_owned();
        argv.push("--ro-bind".to_owned());
        argv.push(host_sock);
        argv.push(target_sock.clone());
        mounted_local_proxy_sockets.push(target_sock);
    }
    if let Some(inf_sock) = bw_opts.and_then(|o| o.local_inference_socket.as_ref()) {
        let host_sock = inf_sock.to_string_lossy().into_owned();
        let target_sock = "/run/hector-local-pro/local-inference.sock".to_owned();
        argv.push("--ro-bind".to_owned());
        argv.push(host_sock);
        argv.push(target_sock.clone());
        mounted_local_proxy_sockets.push(target_sock);
    }

    for (k, v) in child_env {
        argv.push("--setenv".to_owned());
        argv.push(k.clone());
        argv.push(v.clone());
    }

    argv.push("--seccomp".to_owned());
    argv.push(seccomp_fd.to_string());
    argv.push("--".to_owned());
    argv.extend(command.iter().cloned());

    Ok(BubblewrapPlanV1 {
        bwrap_program,
        argv,
        network_namespace_isolated: true,
        seccomp_fd,
        seccomp_filter,
        mounted_local_proxy_sockets,
    })
}

/// Fail-closed preflight check for Linux `bubblewrap` (`bwrap` binary + userns capability).
pub fn check_bubblewrap_availability(program_override: Option<&Path>) -> BackendAvailabilityV1 {
    let program = program_override.unwrap_or_else(|| Path::new(DEFAULT_BWRAP_PATH));
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(program) {
            Ok(meta)
                if meta.is_file()
                    && !meta.file_type().is_symlink()
                    && (meta.mode() & 0o111) != 0
                    && (meta.mode() & 0o022) == 0 => {}
            Ok(_) => {
                return BackendAvailabilityV1 {
                    backend: LocalProBackendV1::LinuxBubblewrap,
                    available: false,
                    program_path: Some(program.to_string_lossy().into_owned()),
                    detail: "bwrap binary is not a trusted regular non-writable executable"
                        .to_owned(),
                };
            }
            Err(err) => {
                return BackendAvailabilityV1 {
                    backend: LocalProBackendV1::LinuxBubblewrap,
                    available: false,
                    program_path: Some(program.to_string_lossy().into_owned()),
                    detail: format!("bwrap binary unavailable: {err}"),
                };
            }
        }

        // Check unprivileged user namespaces capability fail-closed
        if let Ok(val) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            && val.trim() == "0"
        {
            return BackendAvailabilityV1 {
                backend: LocalProBackendV1::LinuxBubblewrap,
                available: false,
                program_path: Some(program.to_string_lossy().into_owned()),
                detail: "kernel.unprivileged_userns_clone=0; bubblewrap confinement unavailable"
                    .to_owned(),
            };
        }
        if let Ok(val) = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
            && val.trim() == "0"
        {
            return BackendAvailabilityV1 {
                backend: LocalProBackendV1::LinuxBubblewrap,
                available: false,
                program_path: Some(program.to_string_lossy().into_owned()),
                detail: "user.max_user_namespaces=0; bubblewrap confinement unavailable".to_owned(),
            };
        }

        BackendAvailabilityV1 {
            backend: LocalProBackendV1::LinuxBubblewrap,
            available: true,
            program_path: Some(program.to_string_lossy().into_owned()),
            detail: "Linux bubblewrap (bwrap) binary and userns capability verified".to_owned(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        BackendAvailabilityV1 {
            backend: LocalProBackendV1::LinuxBubblewrap,
            available: false,
            program_path: Some(program.to_string_lossy().into_owned()),
            detail: "linux_bubblewrap backend is only available on Linux hosts".to_owned(),
        }
    }
}
