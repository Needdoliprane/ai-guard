//! Darwin can observe the exit status of an orphan without adopting it as a
//! subreaper (which would invalidate the PID 1 precondition).
#![cfg(target_os = "macos")]

#[path = "support/broker_ipc_tempdir.rs"]
mod broker_ipc_tempdir;

use anyhow::{Context, Result, ensure};
use std::{
    env, fs,
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    ptr, thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const TEST: &str = "idle_full3_exits_after_parent_dies_before_first_watcher";
const LAUNCHER: &str = "AI_GUARD_TEST_PREWATCH_LAUNCHER";
const INSTALLATION: &str = "AI_GUARD_TEST_PREWATCH_INSTALLATION";
const ROLE: &str = "guard";
const POLL: Duration = Duration::from_millis(20);

fn launch_and_detach(root: &Path) -> Result<()> {
    let installation = env::var(INSTALLATION)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command
        .args(["__broker-enforcer", "--full3-fresh", "--root"])
        .arg(root)
        .args(["--role-name", ROLE, "--max-slots", "1", "--installation-id"])
        .arg(installation)
        .env_clear()
        .env("TMPDIR", root)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: both calls are async-signal-safe. setsid detaches this child.
    // The alarm bounds cleanup if the idle-exit behavior itself regresses.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            libc::alarm(30);
            Ok(())
        });
    }
    let mut guardian = command.spawn()?;
    let authorize_detach = || -> Result<()> {
        let writing = root.join("guardian-pid.new");
        let mut file = fs::File::create_new(&writing)?;
        write!(file, "{}", guardian.id())?;
        fs::rename(writing, root.join("guardian-pid"))?;
        let mut go = [0; 1];
        io::stdin().read_exact(&mut go)?;
        ensure!(go == [1], "observer did not authorize detach");
        Ok(())
    };
    if let Err(error) = authorize_detach() {
        let _ = guardian.kill();
        let _ = guardian.wait();
        return Err(error);
    }
    // Dropping std::process::Child neither signals nor waits for the guardian.
    Ok(())
}

fn parent_pid(pid: libc::pid_t) -> Result<u32> {
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: proc_pidinfo writes one native record to the sized buffer.
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    ensure!(bytes == size, "kernel did not report the guardian's parent");
    // SAFETY: proc_pidinfo initialized the complete record.
    let info = unsafe { info.assume_init() };
    ensure!(info.pbi_pid == pid as u32, "guardian PID changed");
    Ok(info.pbi_ppid)
}

fn subscribe_exit(pid: libc::pid_t) -> Result<OwnedFd> {
    // SAFETY: creates a new file descriptor and immediately transfers ownership.
    let fd = unsafe { libc::kqueue() };
    ensure!(fd >= 0, "cannot create exit event queue");
    let queue = unsafe { OwnedFd::from_raw_fd(fd) };
    let event = libc::kevent {
        ident: pid as _,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT | libc::NOTE_EXITSTATUS,
        data: 0,
        udata: ptr::null_mut(),
    };
    // SAFETY: one initialized subscription is submitted without an output buffer.
    let rc = unsafe { libc::kevent(fd, &event, 1, ptr::null_mut(), 0, ptr::null()) };
    if rc == -1 {
        return Err(io::Error::last_os_error()).context("cannot subscribe to guardian exit status");
    }
    Ok(queue)
}

fn require_clean_exit(queue: &OwnedFd, pid: libc::pid_t) -> Result<()> {
    let mut event = MaybeUninit::<libc::kevent>::uninit();
    let wait = libc::timespec {
        tv_sec: 18,
        tv_nsec: 0,
    };
    // SAFETY: the kernel receives space for one kevent and a bounded timeout.
    let rc = unsafe {
        libc::kevent(
            queue.as_raw_fd(),
            ptr::null(),
            0,
            event.as_mut_ptr(),
            1,
            &wait,
        )
    };
    ensure!(rc == 1, "guardian did not report an exit");
    // SAFETY: one native event was returned.
    let event = unsafe { event.assume_init() };
    ensure!(
        event.ident == pid as usize
            && event.filter == libc::EVFILT_PROC
            && event.flags & libc::EV_ERROR == 0
            && event.fflags & (libc::NOTE_EXIT | libc::NOTE_EXITSTATUS)
                == libc::NOTE_EXIT | libc::NOTE_EXITSTATUS
            && event.data == 0,
        "guardian did not exit with a clean native status"
    );
    Ok(())
}

#[test]
fn idle_full3_exits_after_parent_dies_before_first_watcher() -> Result<()> {
    if let Some(root) = env::var_os(LAUNCHER) {
        return launch_and_detach(Path::new(&root));
    }
    let temp = broker_ipc_tempdir::fixture("or-", ROLE);
    let root = temp.path();
    let installation = Uuid::new_v4().to_string();
    let mut parent = Command::new(env::current_exe()?)
        .args(["--exact", TEST])
        .env_clear()
        .env("TMPDIR", root)
        .env(LAUNCHER, root)
        .env(INSTALLATION, &installation)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let role = root.join(ROLE);
    let ready = role.join("announcements/e-0001.json");
    let deadline = Instant::now() + Duration::from_secs(8);
    while !ready.exists() || !root.join("guardian-pid").exists() {
        ensure!(
            parent.try_wait()?.is_none(),
            "guardian launcher exited early"
        );
        ensure!(
            Instant::now() < deadline,
            "missing fresh guardian announcement"
        );
        thread::sleep(POLL);
    }
    let record: serde_json::Value = serde_json::from_slice(&fs::read(ready)?)?;
    let mut endpoints = fs::read_dir(role.join("endpoints"))?;
    let endpoint = endpoints.next().context("missing endpoint directory")??;
    let socket = fs::symlink_metadata(endpoint.path().join("s"))?;
    ensure!(
        record["version"] == 1
            && record["sequence"] == 1
            && endpoints.next().is_none()
            && socket.file_type().is_socket()
            && record["endpoint"]["socket_inode"] == socket.ino()
            && record["endpoint"]["socket_device"] == socket.dev(),
        "announcement does not identify the guardian socket"
    );
    let genesis: serde_json::Value =
        serde_json::from_slice(&fs::read(role.join("retirement/genesis.json"))?)?;
    ensure!(
        genesis["installation_id"] == installation,
        "wrong Full3 installation"
    );
    // Observe via files and the kernel only. No IPC client ever opens a connection.
    let lease = fs::File::open(role.join(".owner.lock"))?;
    ensure!(
        matches!(lease.try_lock(), Err(fs::TryLockError::WouldBlock)),
        "owner lease was not held"
    );
    let pid: libc::pid_t = fs::read_to_string(root.join("guardian-pid"))?.parse()?;
    ensure!(
        pid > 1 && parent_pid(pid)? == parent.id(),
        "guardian had the wrong parent"
    );
    // SAFETY: getsid is a read-only query on the known child of our launcher.
    ensure!(
        unsafe { libc::getsid(pid) } == pid,
        "guardian was not detached"
    );
    let queue = subscribe_exit(pid)?;
    let since = Instant::now();
    parent
        .stdin
        .take()
        .context("missing launcher control pipe")?
        .write_all(&[1])?;
    while parent.try_wait()?.is_none() {
        ensure!(
            since.elapsed() < Duration::from_secs(2),
            "launcher failed to exit"
        );
        thread::sleep(POLL);
    }
    ensure!(parent.wait()?.success(), "launcher failed");
    ensure!(
        parent_pid(pid)? == 1,
        "guardian was not reparented to PID 1"
    );
    require_clean_exit(&queue, pid)?;
    let elapsed = since.elapsed();
    let path_identity = fs::metadata(role.join(".owner.lock"))?;
    let original = lease.metadata()?;
    ensure!(
        (original.dev(), original.ino()) == (path_identity.dev(), path_identity.ino()),
        "owner lease replaced"
    );
    lease
        .try_lock()
        .context("owner lease unavailable immediately after exit")?;
    ensure!(
        (Duration::from_millis(9500)..Duration::from_secs(14)).contains(&elapsed),
        "unexpected idle grace {elapsed:?}"
    );
    let reap = Instant::now() + Duration::from_secs(2);
    // SAFETY: signal zero only checks existence of the observed process.
    while unsafe { libc::kill(pid, 0) } == 0 {
        ensure!(Instant::now() < reap, "guardian process still present");
        thread::sleep(POLL);
    }
    ensure!(
        io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH),
        "process absence not confirmed"
    );
    eprintln!(
        "full3_prewatcher launcher_pid={} guardian_pid={pid} parent_after=1 session_leader=true watcher_connections=0 exit_status=0 elapsed_ms={} owner_lock=acquired pid_gone=true",
        parent.id(),
        elapsed.as_millis()
    );
    Ok(())
}
