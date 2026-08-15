//! Parent-side sandbox lifecycle and pidfd supervision.

use crate::config::{IdMap, Namespaces};
use crate::error::{Error, SandboxState, Stage};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

use super::Sandbox;

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::unistd::Pid;
use std::time::{Duration, Instant};

#[cfg(test)]
use std::cell::{Cell, RefCell};

/// Signals forwarded by the compatibility blocking runner.
const FORWARDED_SIGNALS: &[Signal] = &[
    Signal::SIGTERM,
    Signal::SIGINT,
    Signal::SIGHUP,
    Signal::SIGQUIT,
    Signal::SIGUSR1,
    Signal::SIGUSR2,
];

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentFailurePoint {
    IdMap,
    SyncPipe,
    SignalFd,
    Poll,
    StatusDecode,
}

#[cfg(test)]
struct ChildProbe {
    pid: libc::pid_t,
    pidfd: OwnedFd,
}

#[cfg(test)]
thread_local! {
    static PARENT_FAILURE: Cell<Option<ParentFailurePoint>> = const { Cell::new(None) };
    static CHILD_PROBE: RefCell<Option<ChildProbe>> = const { RefCell::new(None) };
}

#[cfg(test)]
fn arm_parent_failure(point: ParentFailurePoint) {
    PARENT_FAILURE.with(|failure| {
        assert!(failure.replace(Some(point)).is_none());
    });
    CHILD_PROBE.with(|probe| assert!(probe.borrow().is_none()));
}

#[cfg(test)]
fn take_parent_failure(point: ParentFailurePoint) -> bool {
    PARENT_FAILURE.with(|failure| {
        if failure.get() == Some(point) {
            failure.set(None);
            true
        } else {
            false
        }
    })
}

#[cfg(test)]
fn inject_parent_failure(
    point: ParentFailurePoint,
    stage: Stage,
    context: &'static str,
) -> Result<(), Error> {
    if take_parent_failure(point) {
        Err(Error::Setup {
            stage,
            context: context.into(),
            source: std::io::Error::from_raw_os_error(libc::EIO),
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn record_child_probe(pid: libc::pid_t, pidfd: libc::c_int) {
    let armed = PARENT_FAILURE.with(|failure| failure.get().is_some());
    if !armed {
        return;
    }
    let duplicate = unsafe { libc::fcntl(pidfd, libc::F_DUPFD_CLOEXEC, 3) };
    assert!(duplicate >= 0, "failed to duplicate test pidfd");
    CHILD_PROBE.with(|probe| {
        *probe.borrow_mut() = Some(ChildProbe {
            pid,
            pidfd: unsafe { OwnedFd::from_raw_fd(duplicate) },
        });
    });
}

#[cfg(test)]
fn take_child_probe() -> ChildProbe {
    CHILD_PROBE.with(|probe| probe.borrow_mut().take().expect("missing child probe"))
}

fn supervision_signal_mask() -> SigSet {
    let mut mask = SigSet::empty();
    for &sig in FORWARDED_SIGNALS {
        mask.add(sig);
    }
    mask.add(Signal::SIGCHLD);
    mask
}

struct SignalMaskGuard {
    previous: SigSet,
    restored: bool,
}

impl SignalMaskGuard {
    fn block() -> Result<Self, Error> {
        let previous = SigSet::thread_get_mask().map_err(|source| Error::Setup {
            stage: Stage::Signal,
            context: "failed to read current signal mask".into(),
            source: source.into(),
        })?;
        supervision_signal_mask()
            .thread_block()
            .map_err(|source| Error::Setup {
                stage: Stage::Signal,
                context: "failed to block supervision signals".into(),
                source: source.into(),
            })?;
        Ok(Self {
            previous,
            restored: false,
        })
    }

    fn restore(&mut self) -> Result<(), Error> {
        if self.restored {
            return Ok(());
        }
        self.previous
            .thread_set_mask()
            .map_err(|source| Error::Setup {
                stage: Stage::Signal,
                context: "failed to restore caller signal mask".into(),
                source: source.into(),
            })?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for SignalMaskGuard {
    fn drop(&mut self) {
        if !self.restored
            && let Err(source) = self.previous.thread_set_mask()
        {
            eprintln!("pnut: failed to restore caller signal mask during cleanup: {source}");
        }
    }
}

/// Caller-owned lifecycle authority for one once-mode sandbox.
///
/// State transitions are finite: `Running` becomes either `Completed` after
/// sandbox init is reaped or `Failed` after a terminal supervision error.
/// Successful terminal results are cached, so repeated `try_wait`, `wait`, or
/// `cancel` calls return the same exit code. Operations after `Failed` return a
/// typed lifecycle error. Dropping a live handle sends `SIGKILL` through its
/// pidfd and reaps sandbox init before returning.
pub struct SandboxHandle {
    state: SandboxState,
    exit_code: Option<i32>,
    reaped: bool,
    pidfd: OwnedFd,
    status_read_fd: OwnedFd,
    command_path: String,
}

impl std::fmt::Debug for SandboxHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SandboxHandle")
            .field("state", &self.state)
            .field("exit_code", &self.exit_code)
            .finish_non_exhaustive()
    }
}

impl SandboxHandle {
    /// Return current finite lifecycle state without performing I/O.
    pub fn state(&self) -> SandboxState {
        self.state
    }

    /// Observe terminal status without blocking.
    ///
    /// `Ok(None)` means sandbox init is still alive. Once terminal completion
    /// is observed, sandbox init has been reaped and later calls return cached
    /// status.
    pub fn try_wait(&mut self) -> Result<Option<i32>, Error> {
        match self.state {
            SandboxState::Completed => {
                return self.exit_code.map(Some).ok_or_else(|| Error::Setup {
                    stage: Stage::Status,
                    context: "completed sandbox has no cached exit code".into(),
                    source: std::io::Error::from_raw_os_error(libc::EPROTO),
                });
            }
            SandboxState::Failed => return Err(self.lifecycle_error("observe status")),
            SandboxState::Running => {}
        }

        match waitid_pidfd(&self.pidfd, false) {
            Ok(Some(info)) => self.finish_completion(info).map(Some),
            Ok(None) => Ok(None),
            Err(source) => {
                let original = Error::Setup {
                    stage: Stage::Wait,
                    context: "nonblocking pidfd wait failed".into(),
                    source,
                };
                Err(self.fail_and_cleanup(original))
            }
        }
    }

    /// Wait until sandbox init exits and is reaped.
    ///
    /// Successful status is cached. Repeated waits return the same code.
    pub fn wait(&mut self) -> Result<i32, Error> {
        match self.state {
            SandboxState::Completed => {
                return self.exit_code.ok_or_else(|| Error::Setup {
                    stage: Stage::Status,
                    context: "completed sandbox has no cached exit code".into(),
                    source: std::io::Error::from_raw_os_error(libc::EPROTO),
                });
            }
            SandboxState::Failed => return Err(self.lifecycle_error("wait")),
            SandboxState::Running => {}
        }
        self.wait_running()
    }

    /// Cancel the complete PID namespace, then reap sandbox init.
    ///
    /// Cancellation uses only pidfd identity. If completion won the race, no
    /// signal is sent and cached terminal status is returned. Repeated cancel
    /// calls also return cached status.
    pub fn cancel(&mut self) -> Result<i32, Error> {
        if let Some(code) = self.try_wait()? {
            return Ok(code);
        }

        if let Err(source) = pidfd_send_signal(&self.pidfd, libc::SIGKILL) {
            if source.raw_os_error() == Some(libc::ESRCH) {
                return self.wait_after_cancellation();
            }
            let original = Error::Cleanup {
                context: "cancelling live sandbox through pidfd".into(),
                source,
            };
            return Err(self.fail_and_cleanup(original));
        }
        self.wait_after_cancellation()
    }

    fn wait_after_cancellation(&mut self) -> Result<i32, Error> {
        if let Err(source) = wait_for_pidfd_exit(&self.pidfd) {
            self.state = SandboxState::Failed;
            return Err(Error::Cleanup {
                context: "waiting for cancelled sandbox before cleanup deadline".into(),
                source,
            });
        }
        match waitid_pidfd(&self.pidfd, false) {
            Ok(Some(info)) => self.finish_completion(info),
            Ok(None) => {
                self.state = SandboxState::Failed;
                Err(Error::Cleanup {
                    context: "reaping cancelled sandbox after pidfd readiness".into(),
                    source: std::io::Error::from_raw_os_error(libc::EAGAIN),
                })
            }
            Err(source) => {
                self.state = SandboxState::Failed;
                Err(Error::Cleanup {
                    context: "reaping cancelled sandbox through pidfd".into(),
                    source,
                })
            }
        }
    }

    fn wait_running(&mut self) -> Result<i32, Error> {
        match waitid_pidfd(&self.pidfd, true) {
            Ok(Some(info)) => self.finish_completion(info),
            Ok(None) => {
                let original = Error::Setup {
                    stage: Stage::Wait,
                    context: "blocking pidfd wait returned no child status".into(),
                    source: std::io::Error::from_raw_os_error(libc::EAGAIN),
                };
                Err(self.fail_and_cleanup(original))
            }
            Err(source) => {
                let original = Error::Setup {
                    stage: Stage::Wait,
                    context: "blocking pidfd wait failed".into(),
                    source,
                };
                Err(self.fail_and_cleanup(original))
            }
        }
    }

    fn wait_with_signals(&mut self, forward_signals: bool) -> Result<i32, Error> {
        let mask = supervision_signal_mask();
        #[cfg(test)]
        let sfd_result = if take_parent_failure(ParentFailurePoint::SignalFd) {
            Err(nix::errno::Errno::EIO)
        } else {
            SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
        };
        #[cfg(not(test))]
        let sfd_result =
            SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK);
        let sfd = match sfd_result {
            Ok(sfd) => sfd,
            Err(source) => {
                let original = Error::Setup {
                    stage: Stage::Signal,
                    context: "signalfd creation failed".into(),
                    source: source.into(),
                };
                return Err(self.fail_and_cleanup(original));
            }
        };

        loop {
            let mut fds = [
                PollFd::new(self.pidfd.as_fd(), PollFlags::POLLIN),
                PollFd::new(sfd.as_fd(), PollFlags::POLLIN),
            ];
            #[cfg(test)]
            let poll_result = if take_parent_failure(ParentFailurePoint::Poll) {
                Err(nix::errno::Errno::EIO)
            } else {
                poll(&mut fds, PollTimeout::NONE)
            };
            #[cfg(not(test))]
            let poll_result = poll(&mut fds, PollTimeout::NONE);
            match poll_result {
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(source) => {
                    let original = Error::Setup {
                        stage: Stage::Wait,
                        context: "pidfd/signalfd poll failed".into(),
                        source: source.into(),
                    };
                    return Err(self.fail_and_cleanup(original));
                }
            }

            if fds[0]
                .revents()
                .is_some_and(|events| events.intersects(PollFlags::POLLIN | PollFlags::POLLHUP))
                && let Some(code) = self.try_wait()?
            {
                return Ok(code);
            }

            while let Ok(Some(siginfo)) = sfd.read_signal() {
                if siginfo.ssi_signo == libc::SIGCHLD as u32 {
                    continue;
                }
                let signal = if forward_signals {
                    siginfo.ssi_signo as i32
                } else {
                    libc::SIGKILL
                };
                if let Err(source) = pidfd_send_signal(&self.pidfd, signal) {
                    if source.raw_os_error() == Some(libc::ESRCH) {
                        if let Some(code) = self.try_wait()? {
                            return Ok(code);
                        }
                        continue;
                    }
                    let original = Error::Cleanup {
                        context: format!("forwarding signal {signal} through pidfd"),
                        source,
                    };
                    return Err(self.fail_and_cleanup(original));
                }
            }
        }
    }

    fn finish_completion(&mut self, info: libc::siginfo_t) -> Result<i32, Error> {
        self.reaped = true;
        let exit_code = match exit_code_from_siginfo(&info) {
            Ok(exit_code) => exit_code,
            Err(source) => {
                self.state = SandboxState::Failed;
                return Err(Error::Setup {
                    stage: Stage::Wait,
                    context: "pidfd wait returned unexpected child status".into(),
                    source,
                });
            }
        };

        #[cfg(test)]
        let status_result = if take_parent_failure(ParentFailurePoint::StatusDecode) {
            Err(Error::Setup {
                stage: Stage::Status,
                context: "injected status decoding failure".into(),
                source: std::io::Error::from_raw_os_error(libc::EIO),
            })
        } else {
            decode_child_failure(&self.status_read_fd, &self.command_path)
        };
        #[cfg(not(test))]
        let status_result = decode_child_failure(&self.status_read_fd, &self.command_path);

        match status_result {
            Ok(None) => {
                self.state = SandboxState::Completed;
                self.exit_code = Some(exit_code);
                Ok(exit_code)
            }
            Ok(Some(error)) => {
                self.state = SandboxState::Failed;
                Err(error)
            }
            Err(error) => {
                self.state = SandboxState::Failed;
                Err(error)
            }
        }
    }

    fn fail_and_cleanup(&mut self, original: Error) -> Error {
        self.state = SandboxState::Failed;
        match self.terminate_and_reap() {
            Ok(()) => original,
            Err(source) => Error::Cleanup {
                context: format!("recovering from {original}"),
                source,
            },
        }
    }

    fn terminate_and_reap(&mut self) -> Result<(), std::io::Error> {
        if self.reaped {
            return Ok(());
        }

        match pidfd_send_signal(&self.pidfd, libc::SIGKILL) {
            Ok(()) => {}
            Err(source) if source.raw_os_error() == Some(libc::ESRCH) => {}
            Err(source) => return Err(source),
        }

        wait_for_pidfd_exit(&self.pidfd)?;
        match waitid_pidfd(&self.pidfd, false) {
            Ok(Some(_)) => {
                self.reaped = true;
                Ok(())
            }
            Ok(None) => Err(std::io::Error::from_raw_os_error(libc::EAGAIN)),
            Err(source) if source.raw_os_error() == Some(libc::ECHILD) => {
                self.reaped = true;
                Ok(())
            }
            Err(source) => Err(source),
        }
    }

    fn lifecycle_error(&self, operation: &'static str) -> Error {
        Error::Lifecycle {
            operation,
            state: self.state,
        }
    }
}

fn wait_for_pidfd_exit(pidfd: &OwnedFd) -> Result<(), std::io::Error> {
    wait_for_pidfd_exit_with_timeout(pidfd, CLEANUP_TIMEOUT)
}

fn wait_for_pidfd_exit_with_timeout(
    pidfd: &OwnedFd,
    timeout: Duration,
) -> Result<(), std::io::Error> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "sandbox init did not exit before cleanup deadline",
            ));
        }
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(u16::MAX as u128) as u16;
        let mut fds = [PollFd::new(pidfd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(millis)) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "sandbox init did not exit before cleanup deadline",
                ));
            }
            Ok(_) => {
                let events = fds[0].revents().unwrap_or(PollFlags::empty());
                if events.intersects(PollFlags::POLLIN | PollFlags::POLLHUP) {
                    return Ok(());
                }
                if events.contains(PollFlags::POLLNVAL) {
                    return Err(std::io::Error::from_raw_os_error(libc::EBADF));
                }
                if events.contains(PollFlags::POLLERR) {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(source) => return Err(source.into()),
        }
    }
}

impl Drop for SandboxHandle {
    fn drop(&mut self) {
        if let Err(source) = self.terminate_and_reap() {
            eprintln!("pnut: unrecoverable sandbox cleanup failure: {source}");
            std::process::abort();
        }
    }
}

pub(super) fn start_once_mode(sandbox: &Sandbox) -> Result<SandboxHandle, Error> {
    let (mut handle, mut signal_guard) = start_once_mode_masked(sandbox)?;
    if let Err(original) = signal_guard.restore() {
        return Err(handle.fail_and_cleanup(original));
    }
    Ok(handle)
}

/// Compatibility once-mode runner using the public supervised state machine.
pub(super) fn run_once_mode(sandbox: &Sandbox) -> Result<i32, Error> {
    let (mut handle, mut signal_guard) = start_once_mode_masked(sandbox)?;
    let wait_result = handle.wait_with_signals(sandbox.process.forward_signals);
    let restore_result = signal_guard.restore();

    match (wait_result, restore_result) {
        (Ok(code), Ok(())) => Ok(code),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(wait_error), Err(restore_error)) => Err(Error::Other(format!(
            "{wait_error}; additionally failed to restore caller signal mask: {restore_error}"
        ))),
    }
}

fn start_once_mode_masked(sandbox: &Sandbox) -> Result<(SandboxHandle, SignalMaskGuard), Error> {
    let uid_map = sandbox
        .uid_map
        .as_ref()
        .ok_or_else(|| Error::Other("validated sandbox is missing uid_map".into()))?;
    let gid_map = sandbox
        .gid_map
        .as_ref()
        .ok_or_else(|| Error::Other("validated sandbox is missing gid_map".into()))?;

    let arena = bumpalo::Bump::new();
    let mut spec = sandbox.prepare(&arena).map_err(Error::from)?;
    let command_path = sandbox
        .command
        .args
        .first()
        .cloned()
        .unwrap_or_else(|| "<unknown>".into());

    let (sync_read_fd, sync_write_fd) = pipe_pair()?;
    let (status_read_fd, status_write_fd) = pipe_pair_cloexec()?;
    let mut signal_guard = SignalMaskGuard::block()?;

    let cloned = match do_clone3(clone_flags(&sandbox.namespaces)) {
        Ok(cloned) => cloned,
        Err(error) => {
            if let Err(restore_error) = signal_guard.restore() {
                return Err(Error::Other(format!(
                    "{error}; additionally failed to restore caller signal mask: {restore_error}"
                )));
            }
            return Err(error);
        }
    };

    let child = match cloned {
        CloneResult::Child => {
            unsafe {
                libc::close(sync_write_fd.into_raw_fd());
                libc::close(status_read_fd.into_raw_fd());
            }

            spec.sync_fd = Some(sync_read_fd.as_raw_fd());
            spec.status_fd = Some(status_write_fd.as_raw_fd());

            if sandbox.namespaces.pid {
                pnut_child::run_as_pid1(&mut spec, clone_flags(&sandbox.namespaces));
            } else {
                pnut_child::run_supervised(&mut spec);
            }
        }
        CloneResult::Parent(child) => child,
    };

    drop(sync_read_fd);
    drop(status_write_fd);

    let mut handle = SandboxHandle {
        state: SandboxState::Running,
        exit_code: None,
        reaped: false,
        pidfd: child.pidfd,
        status_read_fd,
        command_path,
    };

    let setup_result = (|| {
        #[cfg(test)]
        inject_parent_failure(
            ParentFailurePoint::IdMap,
            Stage::IdMap,
            "injected ID-map write failure",
        )?;
        write_id_maps(child.pid, uid_map, gid_map)?;
        #[cfg(test)]
        inject_parent_failure(
            ParentFailurePoint::SyncPipe,
            Stage::Sync,
            "injected sync-pipe write failure",
        )?;
        nix::unistd::write(&sync_write_fd, &[0u8]).map_err(|source| Error::Setup {
            stage: Stage::Sync,
            context: "failed to release child after ID-map setup".into(),
            source: source.into(),
        })?;
        Ok(())
    })();
    drop(sync_write_fd);

    if let Err(original) = setup_result {
        let error = handle.fail_and_cleanup(original);
        if let Err(restore_error) = signal_guard.restore() {
            return Err(Error::Other(format!(
                "{error}; additionally failed to restore caller signal mask: {restore_error}"
            )));
        }
        return Err(error);
    }

    Ok((handle, signal_guard))
}

fn waitid_pidfd(
    pidfd: &OwnedFd,
    blocking: bool,
) -> Result<Option<libc::siginfo_t>, std::io::Error> {
    let mut info = unsafe { core::mem::zeroed::<libc::siginfo_t>() };
    let options = libc::WEXITED | if blocking { 0 } else { libc::WNOHANG };

    loop {
        let ret = unsafe {
            libc::waitid(
                libc::P_PIDFD,
                pidfd.as_raw_fd() as libc::id_t,
                &mut info,
                options,
            )
        };
        if ret == 0 {
            let pid = unsafe { info.si_pid() };
            return if pid == 0 { Ok(None) } else { Ok(Some(info)) };
        }
        let source = std::io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(source);
    }
}

fn exit_code_from_siginfo(info: &libc::siginfo_t) -> Result<i32, std::io::Error> {
    let status = unsafe { info.si_status() };
    match info.si_code {
        libc::CLD_EXITED => Ok(status),
        libc::CLD_KILLED | libc::CLD_DUMPED => Ok(128 + status),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected waitid si_code {}", info.si_code),
        )),
    }
}

fn pidfd_send_signal(pidfd: &OwnedFd, signal: i32) -> Result<(), std::io::Error> {
    loop {
        let ret = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                signal,
                core::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let source = std::io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(source);
    }
}

fn decode_child_failure(
    status_read_fd: &OwnedFd,
    command_path: &str,
) -> Result<Option<Error>, Error> {
    let mut bytes = [0u8; core::mem::size_of::<pnut_child::ChildFailure>()];
    let mut filled = 0usize;

    loop {
        let ret = unsafe {
            libc::read(
                status_read_fd.as_raw_fd(),
                bytes[filled..].as_mut_ptr().cast(),
                bytes.len() - filled,
            )
        };
        if ret > 0 {
            filled += ret as usize;
            if filled == bytes.len() {
                break;
            }
            continue;
        }
        if ret == 0 {
            break;
        }
        let source = std::io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(Error::Setup {
            stage: Stage::Status,
            context: "failed to read child status record".into(),
            source,
        });
    }

    if filled == 0 {
        return Ok(None);
    }
    if filled != bytes.len() {
        return Err(status_protocol_error(format!(
            "partial child status record: got {filled} of {} bytes",
            bytes.len()
        )));
    }

    let failure: pnut_child::ChildFailure =
        unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) };
    if failure.version != pnut_child::ChildFailure::VERSION {
        return Err(status_protocol_error(format!(
            "unsupported child status version {}",
            failure.version
        )));
    }
    let Some(stage) = pnut_child::Stage::from_u16(failure.stage) else {
        return Err(status_protocol_error(format!(
            "unknown child status stage {}",
            failure.stage
        )));
    };

    let message = format_child_failure(&failure, stage, command_path);
    Ok(Some(Error::ChildSetup {
        stage,
        errno: failure.errno,
        detail: failure.detail,
        exit_code: failure.exit_code,
        message,
    }))
}

fn status_protocol_error(context: String) -> Error {
    Error::Setup {
        stage: Stage::Status,
        context,
        source: std::io::Error::from_raw_os_error(libc::EPROTO),
    }
}

fn format_child_failure(
    failure: &pnut_child::ChildFailure,
    stage: pnut_child::Stage,
    command_path: &str,
) -> String {
    use pnut_child::Stage as ChildStage;

    let errno_desc = if failure.errno == 0 {
        String::new()
    } else {
        std::io::Error::from_raw_os_error(failure.errno).to_string()
    };

    match stage {
        ChildStage::Exec if failure.detail == -1 => {
            format!("failed to launch sandbox target: {errno_desc}")
        }
        ChildStage::Exec if failure.detail == -2 => {
            "sandbox target returned nonterminal wait status".into()
        }
        ChildStage::Exec if failure.detail == -3 => {
            "PID-1 reaper received invalid descendant pid".into()
        }
        ChildStage::Exec if failure.detail == -4 => {
            "PID-1 reaper lost sandbox target status".into()
        }
        ChildStage::Exec if failure.detail == -5 => {
            format!("PID-1 descendant wait failed: {errno_desc}")
        }
        ChildStage::Exec if failure.detail == -6 => {
            format!("PID-1 signal wait failed: {errno_desc}")
        }
        ChildStage::Exec if failure.detail == -7 => {
            format!("PID-1 target signal forwarding failed: {errno_desc}")
        }
        ChildStage::Exec if failure.detail == -8 => {
            format!("sandbox target namespace isolation failed: {errno_desc}")
        }
        ChildStage::Exec if failure.detail == -9 => {
            format!("sandbox target signal reset failed: {errno_desc}")
        }
        ChildStage::Exec if failure.errno == libc::ENOENT => {
            format!("command not found: {command_path}")
        }
        ChildStage::Exec if failure.errno == libc::EACCES => {
            format!("permission denied: {command_path}")
        }
        ChildStage::Exec => format!("exec failed: {errno_desc}"),
        ChildStage::Mount if failure.detail >= 0 => format!(
            "mount setup failed (entry {}): {errno_desc}",
            failure.detail
        ),
        ChildStage::Mount => format!("mount setup failed: {errno_desc}"),
        ChildStage::ParentDeathSignal => {
            format!("failed to set PR_SET_PDEATHSIG: {errno_desc}")
        }
        ChildStage::ParentCheck => "parent already exited".to_string(),
        ChildStage::SyncWait => "parent failed during setup".to_string(),
        ChildStage::Dumpable => format!("failed to set PR_SET_DUMPABLE: {errno_desc}"),
        ChildStage::Hostname => format!("failed to set hostname: {errno_desc}"),
        ChildStage::Network => format!("loopback setup failed: {errno_desc}"),
        ChildStage::Rlimit => format!("rlimits setup failed: {errno_desc}"),
        ChildStage::Landlock => format!("landlock setup failed: {errno_desc}"),
        ChildStage::Env => format!("environment setup failed: {errno_desc}"),
        ChildStage::Capabilities => format!("capability setup failed: {errno_desc}"),
        ChildStage::Setsid => format!("setsid failed: {errno_desc}"),
        ChildStage::Fd => format!("fd setup failed: {errno_desc}"),
        ChildStage::Tsc => format!("failed to set TSC: {errno_desc}"),
        ChildStage::NoNewPrivs => format!("failed to set NO_NEW_PRIVS: {errno_desc}"),
        ChildStage::Mdwe => format!("failed to set PR_SET_MDWE: {errno_desc}"),
        ChildStage::Seccomp => {
            format!("seccomp filter installation failed: {errno_desc}")
        }
        ChildStage::Cwd => format!("failed to set working directory: {errno_desc}"),
    }
}

fn pipe_pair() -> Result<(OwnedFd, OwnedFd), Error> {
    nix::unistd::pipe().map_err(|source| Error::Setup {
        stage: Stage::Clone,
        context: "pipe() failed".into(),
        source: source.into(),
    })
}

fn pipe_pair_cloexec() -> Result<(OwnedFd, OwnedFd), Error> {
    use nix::fcntl::OFlag;
    nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|source| Error::Setup {
        stage: Stage::Clone,
        context: "pipe2(O_CLOEXEC) failed".into(),
        source: source.into(),
    })
}

pub(super) fn write_id_maps(child_pid: Pid, uid_map: &IdMap, gid_map: &IdMap) -> Result<(), Error> {
    let pid = child_pid.as_raw();

    let setgroups_path = format!("/proc/{pid}/setgroups");
    std::fs::write(&setgroups_path, "deny").map_err(|source| Error::Setup {
        stage: Stage::IdMap,
        context: format!("failed to write {setgroups_path}"),
        source,
    })?;

    let uid_map_path = format!("/proc/{pid}/uid_map");
    let uid_map_content = format!("{} {} {}\n", uid_map.inside, uid_map.outside, uid_map.count);
    std::fs::write(&uid_map_path, &uid_map_content).map_err(|source| Error::Setup {
        stage: Stage::IdMap,
        context: format!("failed to write {uid_map_path}"),
        source,
    })?;

    let gid_map_path = format!("/proc/{pid}/gid_map");
    let gid_map_content = format!("{} {} {}\n", gid_map.inside, gid_map.outside, gid_map.count);
    std::fs::write(&gid_map_path, &gid_map_content).map_err(|source| Error::Setup {
        stage: Stage::IdMap,
        context: format!("failed to write {gid_map_path}"),
        source,
    })?;

    Ok(())
}

pub(super) fn clone_flags(ns: &Namespaces) -> u64 {
    let table: &[(bool, i32)] = &[
        (ns.user, libc::CLONE_NEWUSER),
        (ns.pid, libc::CLONE_NEWPID),
        (ns.mount, libc::CLONE_NEWNS),
        (ns.uts, libc::CLONE_NEWUTS),
        (ns.ipc, libc::CLONE_NEWIPC),
        (ns.net, libc::CLONE_NEWNET),
        (ns.cgroup, libc::CLONE_NEWCGROUP),
        (ns.time, libc::CLONE_NEWTIME),
    ];
    table
        .iter()
        .filter(|(enabled, _)| *enabled)
        .fold(0u64, |flags, &(_, flag)| flags | flag as u64)
}

#[repr(C)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
}

struct ChildHandle {
    pid: Pid,
    pidfd: OwnedFd,
}

enum CloneResult {
    Child,
    Parent(ChildHandle),
}

fn do_clone3(flags: u64) -> Result<CloneResult, Error> {
    let mut pidfd_raw: i32 = -1;
    let args = CloneArgs {
        flags: flags | libc::CLONE_PIDFD as u64,
        pidfd: &mut pidfd_raw as *mut i32 as u64,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: Signal::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &args as *const CloneArgs,
            core::mem::size_of::<CloneArgs>(),
        )
    };
    if ret == -1 {
        return Err(Error::Setup {
            stage: Stage::Clone,
            context: "clone3 failed".into(),
            source: std::io::Error::last_os_error(),
        });
    }
    if ret == 0 {
        return Ok(CloneResult::Child);
    }
    let pid = Pid::from_raw(ret as i32);
    if pidfd_raw < 0 {
        eprintln!("pnut: clone3 violated CLONE_PIDFD contract; aborting");
        std::process::abort();
    }
    #[cfg(test)]
    record_child_probe(pid.as_raw(), pidfd_raw);

    Ok(CloneResult::Parent(ChildHandle {
        pid,
        pidfd: unsafe { OwnedFd::from_raw_fd(pidfd_raw) },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live_handle() -> (SandboxHandle, libc::pid_t) {
        let child = match do_clone3(0).unwrap() {
            CloneResult::Child => loop {
                unsafe { libc::pause() };
            },
            CloneResult::Parent(child) => child,
        };
        let (status_read_fd, status_write_fd) = pipe_pair_cloexec().unwrap();
        drop(status_write_fd);

        let pid = child.pid.as_raw();
        (
            SandboxHandle {
                state: SandboxState::Running,
                exit_code: None,
                reaped: false,
                pidfd: child.pidfd,
                status_read_fd,
                command_path: "/bin/true".into(),
            },
            pid,
        )
    }

    fn supervised_sandbox(args: &[&str]) -> Sandbox {
        let mut builder = crate::SandboxBuilder::new();
        builder
            .uid_map(0, unsafe { libc::getuid() }, 1)
            .gid_map(0, unsafe { libc::getgid() }, 1)
            .command_with_args(args.iter().copied());
        builder.build().unwrap()
    }

    fn assert_setup_stage(error: Error, expected: Stage) {
        assert!(matches!(error, Error::Setup { stage, .. } if stage == expected));
    }

    fn assert_child_reaped(probe: ChildProbe) {
        wait_for_pidfd_exit(&probe.pidfd).unwrap();
        let pidfd_error = waitid_pidfd(&probe.pidfd, false).unwrap_err();
        assert_eq!(pidfd_error.raw_os_error(), Some(libc::ECHILD));

        let waited = unsafe { libc::waitpid(probe.pid, core::ptr::null_mut(), libc::WNOHANG) };
        assert_eq!(waited, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn every_real_post_clone_parent_failure_site_kills_and_reaps() {
        arm_parent_failure(ParentFailurePoint::IdMap);
        let sandbox = supervised_sandbox(&["/bin/sleep", "60"]);
        assert_setup_stage(sandbox.start().unwrap_err(), Stage::IdMap);
        assert_child_reaped(take_child_probe());

        arm_parent_failure(ParentFailurePoint::SyncPipe);
        let sandbox = supervised_sandbox(&["/bin/sleep", "60"]);
        assert_setup_stage(sandbox.start().unwrap_err(), Stage::Sync);
        assert_child_reaped(take_child_probe());

        arm_parent_failure(ParentFailurePoint::SignalFd);
        let sandbox = supervised_sandbox(&["/bin/sleep", "60"]);
        assert_setup_stage(sandbox.run().unwrap_err(), Stage::Signal);
        assert_child_reaped(take_child_probe());

        arm_parent_failure(ParentFailurePoint::Poll);
        let sandbox = supervised_sandbox(&["/bin/sleep", "60"]);
        assert_setup_stage(sandbox.run().unwrap_err(), Stage::Wait);
        assert_child_reaped(take_child_probe());

        arm_parent_failure(ParentFailurePoint::StatusDecode);
        let sandbox = supervised_sandbox(&["/bin/true"]);
        let mut handle = sandbox.start().unwrap();
        assert_setup_stage(handle.wait().unwrap_err(), Stage::Status);
        assert_eq!(handle.state(), SandboxState::Failed);
        assert_child_reaped(take_child_probe());
    }

    #[test]
    fn cleanup_failure_is_typed_and_never_success() {
        let (mut handle, _) = live_handle();
        let recovery_raw =
            unsafe { libc::fcntl(handle.pidfd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        assert!(recovery_raw >= 0);
        let recovery_pidfd = unsafe { OwnedFd::from_raw_fd(recovery_raw) };
        assert_eq!(unsafe { libc::close(handle.pidfd.as_raw_fd()) }, 0);

        let returned = handle.fail_and_cleanup(Error::Setup {
            stage: Stage::Wait,
            context: "injected wait failure".into(),
            source: std::io::Error::from_raw_os_error(libc::EIO),
        });

        assert!(matches!(returned, Error::Cleanup { .. }));
        assert_eq!(handle.state, SandboxState::Failed);
        assert!(matches!(handle.wait(), Err(Error::Lifecycle { .. })));
        assert!(matches!(handle.cancel(), Err(Error::Lifecycle { .. })));
        pidfd_send_signal(&recovery_pidfd, libc::SIGKILL).unwrap();
        wait_for_pidfd_exit(&recovery_pidfd).unwrap();
        assert!(waitid_pidfd(&recovery_pidfd, false).unwrap().is_some());
        handle.reaped = true;
    }

    #[test]
    fn cleanup_wait_has_a_hard_deadline() {
        let (mut handle, _) = live_handle();
        let error = wait_for_pidfd_exit_with_timeout(&handle.pidfd, Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(handle.cancel().unwrap(), 128 + libc::SIGKILL);
    }
}
