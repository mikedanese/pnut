//! Process-control helpers for the post-`clone3`, pre-`execve` phase.

use core::ffi::CStr;

use crate::error::{Errno, Result};
use crate::spec::ExecSpec;

const SUPERVISION_SIGNALS: &[libc::c_int] = &[
    libc::SIGTERM,
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGCHLD,
];

unsafe extern "C" {
    static mut environ: *mut *mut libc::c_char;
}

/// A small subset of `prctl` options commonly used during child setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Prctl {
    Dumpable,
    NoNewPrivs,
    Mdwe,
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Tsc,
    ParentDeathSignal,
}

impl Prctl {
    fn option(self) -> libc::c_int {
        match self {
            Self::Dumpable => libc::PR_SET_DUMPABLE,
            Self::NoNewPrivs => libc::PR_SET_NO_NEW_PRIVS,
            Self::Mdwe => libc::PR_SET_MDWE,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Self::Tsc => libc::PR_SET_TSC,
            Self::ParentDeathSignal => libc::PR_SET_PDEATHSIG,
        }
    }
}

/// Call `prctl(option, arg2, arg3, arg4, arg5)`.
pub fn prctl_set(
    option: Prctl,
    arg2: libc::c_ulong,
    arg3: libc::c_ulong,
    arg4: libc::c_ulong,
    arg5: libc::c_ulong,
) -> Result<()> {
    prctl_raw(option.option(), arg2, arg3, arg4, arg5)
}

/// Call `prctl(option, arg2, arg3, arg4, arg5)` with a raw option code.
pub fn prctl_raw(
    option: libc::c_int,
    arg2: libc::c_ulong,
    arg3: libc::c_ulong,
    arg4: libc::c_ulong,
    arg5: libc::c_ulong,
) -> Result<()> {
    let ret = unsafe { libc::prctl(option, arg2, arg3, arg4, arg5) };
    if ret == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// Return the current parent pid.
pub fn getppid() -> libc::pid_t {
    unsafe { libc::getppid() }
}

fn supervision_signal_set() -> Result<libc::sigset_t> {
    let mut set = unsafe { core::mem::zeroed::<libc::sigset_t>() };
    if unsafe { libc::sigemptyset(&mut set) } != 0 {
        return Err(Errno::last());
    }

    for &signal in SUPERVISION_SIGNALS {
        if unsafe { libc::sigaddset(&mut set, signal) } != 0 {
            return Err(Errno::last());
        }
    }
    Ok(set)
}

extern "C" fn supervision_signal_handler(_: libc::c_int) {}

/// Return inherited supervision signal mask for a direct target.
pub(crate) fn inherited_supervision_signals() -> Result<libc::sigset_t> {
    supervision_signal_set()
}

/// Install caught supervision signal actions and keep them blocked for
/// synchronous PID-1 handling.
pub(crate) fn prepare_pid1_signals() -> Result<libc::sigset_t> {
    let set = supervision_signal_set()?;

    for &signal in SUPERVISION_SIGNALS {
        let mut action = unsafe { core::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = supervision_signal_handler as usize;
        action.sa_flags = libc::SA_RESTART;
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
            return Err(Errno::last());
        }
        if unsafe { libc::sigaction(signal, &action, core::ptr::null_mut()) } != 0 {
            return Err(Errno::last());
        }
    }

    if unsafe { libc::sigprocmask(libc::SIG_BLOCK, &set, core::ptr::null_mut()) } != 0 {
        return Err(Errno::last());
    }
    Ok(set)
}

/// Reset PID-1's caught supervision dispositions before target execution.
pub(crate) fn reset_target_signals() -> Result<()> {
    for &signal in SUPERVISION_SIGNALS {
        let mut action = unsafe { core::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = libc::SIG_DFL;
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
            return Err(Errno::last());
        }
        if unsafe { libc::sigaction(signal, &action, core::ptr::null_mut()) } != 0 {
            return Err(Errno::last());
        }
    }
    Ok(())
}

/// Unblock only signals added by parent supervision, preserving caller mask.
pub(crate) fn unblock_supervision_signals(set: &libc::sigset_t) -> Result<()> {
    let ret = unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, set, core::ptr::null_mut()) };
    if ret == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// Wait synchronously for one blocked supervision signal.
pub(crate) fn wait_supervision_signal(set: &libc::sigset_t) -> Result<libc::c_int> {
    loop {
        let ret = unsafe { libc::sigwaitinfo(set, core::ptr::null_mut()) };
        if ret >= 0 {
            return Ok(ret);
        }
        let err = Errno::last();
        if err.0 != libc::EINTR {
            return Err(err);
        }
    }
}

/// Clone one target child without invoking libc atfork handlers.
pub(crate) fn clone_target() -> Result<libc::pid_t> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_clone,
            libc::SIGCHLD,
            0usize,
            0usize,
            0usize,
            0usize,
        )
    };
    if ret >= 0 {
        Ok(ret as libc::pid_t)
    } else {
        Err(Errno::last())
    }
}

/// Move target into a child user namespace, map its current outer IDs, then
/// create all requested non-PID namespaces owned by that child user namespace.
pub(crate) fn isolate_target(namespace_flags: u64) -> Result<()> {
    let outer_uid = unsafe { libc::geteuid() };
    let outer_gid = unsafe { libc::getegid() };
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        return Err(Errno::last());
    }

    write_proc_file(c"/proc/self/setgroups", b"deny")?;
    write_id_map(c"/proc/self/uid_map", outer_uid)?;
    write_id_map(c"/proc/self/gid_map", outer_gid)?;

    let flags = namespace_flags & !(libc::CLONE_NEWUSER as u64) & !(libc::CLONE_NEWPID as u64);
    if flags != 0 && unsafe { libc::unshare(flags as libc::c_int) } != 0 {
        return Err(Errno::last());
    }
    Ok(())
}

fn write_proc_file(path: &CStr, bytes: &[u8]) -> Result<()> {
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(Errno::last());
    }
    let result = loop {
        let ret = unsafe { libc::write(raw, bytes.as_ptr().cast(), bytes.len()) };
        if ret == bytes.len() as isize {
            break Ok(());
        }
        if ret >= 0 {
            break Err(Errno::new(libc::EIO));
        }
        let error = Errno::last();
        if error.0 != libc::EINTR {
            break Err(error);
        }
    };
    let close_result = unsafe { libc::close(raw) };
    result?;
    if close_result != 0 {
        return Err(Errno::last());
    }
    Ok(())
}

fn write_id_map(path: &CStr, outer_id: u32) -> Result<()> {
    let mut bytes = [0u8; 32];
    bytes[0] = b'0';
    bytes[1] = b' ';
    let mut end = 2;
    end += write_decimal(outer_id, &mut bytes[end..]);
    bytes[end..end + 3].copy_from_slice(b" 1\n");
    write_proc_file(path, &bytes[..end + 3])
}

fn write_decimal(mut value: u32, output: &mut [u8]) -> usize {
    let mut reverse = [0u8; 10];
    let mut len = 0;
    loop {
        reverse[len] = b'0' + (value % 10) as u8;
        len += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for index in 0..len {
        output[index] = reverse[len - index - 1];
    }
    len
}

/// Forward one signal to known-live direct target child.
pub(crate) fn signal_target(target: libc::pid_t, signal: libc::c_int) -> Result<()> {
    let ret = unsafe { libc::kill(target, signal) };
    if ret == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// Nonblocking wait for any descendant.
pub(crate) fn wait_any(status: &mut libc::c_int) -> Result<libc::pid_t> {
    let ret = unsafe { libc::waitpid(-1, status, libc::WNOHANG) };
    if ret >= 0 {
        Ok(ret)
    } else {
        Err(Errno::last())
    }
}

/// Convert a wait status into pnut's numeric exit-code convention.
pub(crate) fn wait_status_exit_code(status: libc::c_int) -> Option<libc::c_int> {
    if libc::WIFEXITED(status) {
        Some(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Some(128 + libc::WTERMSIG(status))
    } else {
        None
    }
}

/// Create a new session with `setsid()`.
pub fn setsid() -> Result<libc::pid_t> {
    let ret = unsafe { libc::setsid() };
    if ret >= 0 {
        Ok(ret)
    } else {
        Err(Errno::last())
    }
}

/// Set the hostname in the current UTS namespace.
pub fn sethostname(hostname: &CStr) -> Result<()> {
    let bytes = hostname.to_bytes();
    let ret = unsafe {
        libc::sethostname(
            bytes.as_ptr().cast::<libc::c_char>(),
            bytes.len() as libc::size_t,
        )
    };
    if ret == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// Change the current working directory.
pub fn chdir(path: &CStr) -> Result<()> {
    let ret = unsafe { libc::chdir(path.as_ptr()) };
    if ret == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// Borrow the current process environment pointer.
pub fn current_environ() -> *const *const libc::c_char {
    unsafe { environ.cast::<*const libc::c_char>() }
}

/// Replace the current process image via `execve`.
///
/// On success execve never returns, so this function always returns an error.
pub fn execve(spec: &ExecSpec<'_>, envp: *const *const libc::c_char) -> Errno {
    unsafe { libc::execve(spec.path.as_ptr(), spec.argv.as_ptr(), envp.cast_mut()) };
    Errno::last()
}

/// Exit immediately without running destructors or stdio cleanup.
pub fn exit_immediately(code: libc::c_int) -> ! {
    unsafe { libc::_exit(code) }
}
