//! Multi-threaded fork-server safety tests.
//!
//! These tests prove that a single `Sandbox` can be shared by reference across
//! multiple OS threads and that each thread can independently call
//! `Sandbox::run()` without deadlocks, data races, or surprising failures.
//!
//! The pnut-child refactor (no_std, no heap) was motivated by making the
//! library safe to use from multi-threaded programs — post-fork code can't
//! deadlock on locks inherited from dead sibling threads. These tests
//! validate that premise end-to-end.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::mpsc;
use std::thread;

use pnut::{RunMode, Sandbox, SandboxBuilder, SandboxState, SeccompSource};

fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

fn current_gid() -> u32 {
    unsafe { libc::getgid() }
}

fn base_builder() -> SandboxBuilder {
    let mut builder = SandboxBuilder::new();
    builder.uid_map(0, current_uid(), 1);
    builder.gid_map(0, current_gid(), 1);
    builder
}

const THREADS: usize = 8;
const ITERS_PER_THREAD: usize = 4;

/// Spawn `THREADS` workers each invoking `sandbox.run()` `ITERS_PER_THREAD`
/// times, then flatten and assert every result is `Ok(0)`.
fn hammer(sandbox: &Sandbox) {
    let results: Vec<Vec<Result<i32, pnut::Error>>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            handles.push(scope.spawn(|| {
                let mut local = Vec::with_capacity(ITERS_PER_THREAD);
                for _ in 0..ITERS_PER_THREAD {
                    local.push(sandbox.run());
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let flat: Vec<Result<i32, pnut::Error>> = results.into_iter().flatten().collect();
    assert_eq!(
        flat.len(),
        THREADS * ITERS_PER_THREAD,
        "expected {} total runs",
        THREADS * ITERS_PER_THREAD
    );

    for (idx, r) in flat.iter().enumerate() {
        match r {
            Ok(code) => assert_eq!(*code, 0, "run #{idx} returned non-zero exit: {code}"),
            Err(e) => panic!("run #{idx} returned Err: {e:?}"),
        }
    }
}

#[test]
fn parallel_run_plain() {
    let mut builder = base_builder();
    builder.command("/bin/true");
    let sandbox = builder.build().unwrap();
    hammer(&sandbox);
}

#[test]
fn parallel_run_with_seccomp() {
    // Permissive seccomp policy: the point is to prove the compiled
    // kafel::BpfProgram inside the Sandbox can be read concurrently and
    // installed into each child. `/bin/true` just needs to execve and exit,
    // so `allow_default_policy` with a DEFAULT ALLOW fallback is plenty.
    let policy = "USE allow_default_policy DEFAULT ALLOW\n";

    let mut builder = base_builder();
    builder.command("/bin/true");
    builder.seccomp(SeccompSource::Inline(policy.to_string()));
    let sandbox = builder.build().unwrap();
    hammer(&sandbox);
}

#[test]
fn supervised_success_and_repeated_terminal_operations() {
    let mut builder = base_builder();
    builder.command("/bin/true");
    let sandbox = builder.build().unwrap();

    let mut handle = sandbox.start().unwrap();
    assert_eq!(handle.state(), SandboxState::Running);
    assert_eq!(handle.wait().unwrap(), 0);
    assert_eq!(handle.state(), SandboxState::Completed);
    assert_eq!(handle.try_wait().unwrap(), Some(0));
    assert_eq!(handle.wait().unwrap(), 0);
    assert_eq!(handle.cancel().unwrap(), 0);
}

#[test]
fn supervised_nonzero_and_signal_status() {
    let mut nonzero_builder = base_builder();
    nonzero_builder.command_with_args(["/bin/sh", "-c", "exit 7"]);
    let mut nonzero = nonzero_builder.build().unwrap().start().unwrap();
    assert_eq!(nonzero.wait().unwrap(), 7);

    let mut signal_builder = base_builder();
    signal_builder.command_with_args(["/bin/sh", "-c", "kill -TERM $$"]);
    let mut signaled = signal_builder.build().unwrap().start().unwrap();
    assert_eq!(signaled.wait().unwrap(), 128 + libc::SIGTERM);
}

#[test]
fn natural_completion_waits_for_orphans_and_preserves_target_status() {
    let mut progress_pipe = [-1; 2];
    let mut release_pipe = [-1; 2];
    let mut target_exit_pipe = [-1; 2];
    for pipe in [&mut progress_pipe, &mut release_pipe, &mut target_exit_pipe] {
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
    }
    let progress_read = unsafe { OwnedFd::from_raw_fd(progress_pipe[0]) };
    let progress_write = unsafe { OwnedFd::from_raw_fd(progress_pipe[1]) };
    let release_read = unsafe { OwnedFd::from_raw_fd(release_pipe[0]) };
    let release_write = unsafe { OwnedFd::from_raw_fd(release_pipe[1]) };
    let target_exit_read = unsafe { OwnedFd::from_raw_fd(target_exit_pipe[0]) };
    let target_exit_write = unsafe { OwnedFd::from_raw_fd(target_exit_pipe[1]) };

    let mut builder = base_builder();
    builder
        .fd()
        .map(release_read.as_raw_fd(), 8)
        .map(progress_write.as_raw_fd(), 9)
        .map(target_exit_write.as_raw_fd(), 10);
    builder.command_with_args([
        "/bin/sh",
        "-c",
        "( exec 10>&-; ( exec 10>&-; read x <&8; printf d >&9 ) & ) & \
         printf t >&9; exit 23",
    ]);

    let mut handle = builder.build().unwrap().start().unwrap();
    drop(progress_write);
    drop(release_read);
    drop(target_exit_write);

    let mut byte = [0u8; 1];
    assert_eq!(
        unsafe { libc::read(progress_read.as_raw_fd(), byte.as_mut_ptr().cast(), 1) },
        1
    );
    assert_eq!(byte, [b't']);
    assert_eq!(
        unsafe { libc::read(target_exit_read.as_raw_fd(), byte.as_mut_ptr().cast(), 1,) },
        0,
        "target exit descriptor remained open"
    );
    assert_eq!(handle.try_wait().unwrap(), None);

    assert_eq!(
        unsafe { libc::write(release_write.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    drop(release_write);
    assert_eq!(
        unsafe { libc::read(progress_read.as_raw_fd(), byte.as_mut_ptr().cast(), 1) },
        1
    );
    assert_eq!(byte, [b'd']);

    assert_eq!(handle.wait().unwrap(), 23);
    assert_eq!(handle.state(), SandboxState::Completed);
    assert_eq!(handle.try_wait().unwrap(), Some(23));
    assert_eq!(
        unsafe { libc::read(progress_read.as_raw_fd(), byte.as_mut_ptr().cast(), 1) },
        0,
        "reaped descendant retained progress descriptor"
    );
}

#[test]
fn child_setup_failure_is_typed_and_terminal_operations_are_stable() {
    let mut builder = base_builder();
    builder.command("/pnut-test-command-does-not-exist");
    let mut handle = builder.build().unwrap().start().unwrap();

    let error = handle.wait().unwrap_err();
    assert!(matches!(
        error,
        pnut::Error::ChildSetup {
            stage: pnut::ChildStage::Exec,
            errno: libc::ENOENT,
            exit_code: 127,
            ..
        }
    ));
    assert_eq!(handle.state(), SandboxState::Failed);

    for _ in 0..2 {
        assert!(matches!(
            handle.try_wait(),
            Err(pnut::Error::Lifecycle {
                state: SandboxState::Failed,
                ..
            })
        ));
        assert!(matches!(
            handle.wait(),
            Err(pnut::Error::Lifecycle {
                state: SandboxState::Failed,
                ..
            })
        ));
        assert!(matches!(
            handle.cancel(),
            Err(pnut::Error::Lifecycle {
                state: SandboxState::Failed,
                ..
            })
        ));
    }
}

#[test]
fn compatibility_runner_forwards_ancestor_terminal_signal() {
    let mut pipe = [-1; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let read_fd = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(pipe[1]) };

    let mut builder = base_builder();
    builder.fd().map(write_fd.as_raw_fd(), 9);
    builder.command_with_args(["/bin/sh", "-c", "printf x >&9; sleep 60"]);
    let sandbox = builder.build().unwrap();

    let (tid_sender, tid_receiver) = mpsc::channel();
    let worker = thread::spawn(move || {
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t };
        tid_sender.send(tid).unwrap();
        sandbox.run()
    });
    let worker_tid = tid_receiver.recv().unwrap();
    let mut ready = [0u8; 1];
    assert_eq!(
        unsafe { libc::read(read_fd.as_raw_fd(), ready.as_mut_ptr().cast(), 1) },
        1
    );
    drop(write_fd);
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), worker_tid, libc::SIGTERM) },
        0
    );
    assert_eq!(worker.join().unwrap().unwrap(), 128 + libc::SIGTERM);
}

#[test]
fn supervised_cancel_reaps_live_sandbox() {
    let mut builder = base_builder();
    builder.command_with_args(["/bin/sh", "-c", "sleep 60"]);
    let mut handle = builder.build().unwrap().start().unwrap();

    assert_eq!(handle.cancel().unwrap(), 128 + libc::SIGKILL);
    assert_eq!(handle.state(), SandboxState::Completed);
    assert_eq!(handle.cancel().unwrap(), 128 + libc::SIGKILL);
    assert_eq!(handle.wait().unwrap(), 128 + libc::SIGKILL);
}

#[test]
fn dropped_live_handle_kills_and_reaps_before_returning() {
    let mut builder = base_builder();
    builder.command_with_args(["/bin/sh", "-c", "sleep 60"]);
    let handle = builder.build().unwrap().start().unwrap();

    let started = std::time::Instant::now();
    drop(handle);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "dropping live handle did not complete bounded SIGKILL cleanup"
    );
}

#[test]
fn execve_mode_rejects_supervised_start() {
    let mut builder = base_builder();
    builder.mode(RunMode::Execve).command("/bin/true");
    builder.namespaces().pid = false;
    let sandbox = builder.build().unwrap();

    assert!(matches!(
        sandbox.start(),
        Err(pnut::Error::SupervisionUnavailable)
    ));
}

#[test]
fn supervised_start_requires_pid_namespace() {
    let mut builder = base_builder();
    builder.command("/bin/true");
    builder.namespaces().pid = false;
    let sandbox = builder.build().unwrap();

    assert!(matches!(
        sandbox.start(),
        Err(pnut::Error::PidNamespaceRequired)
    ));
}

#[test]
fn target_cannot_read_pid1_inherited_environment_or_fds() {
    let mut builder = base_builder();
    builder
        .mounts()
        .bind("/usr", "/usr")
        .bind("/lib", "/lib")
        .bind("/lib64", "/lib64")
        .bind("/bin", "/bin")
        .proc("/proc");
    builder.command_with_args([
        "/bin/sh",
        "-c",
        "! /bin/cat /proc/1/environ >/dev/null 2>&1 && \
         ! /bin/cat /proc/1/mem >/dev/null 2>&1 && \
         ! /usr/bin/readlink /proc/1/fd/0 >/dev/null 2>&1",
    ]);

    let mut handle = builder.build().unwrap().start().unwrap();
    assert_eq!(handle.wait().unwrap(), 0);
}

#[test]
fn cancellation_closes_setpgid_setsid_double_fork_and_daemon_descendants() {
    let mut pipe = [-1; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let read_fd = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(pipe[1]) };

    let mut builder = base_builder();
    builder.fd().map(write_fd.as_raw_fd(), 9);
    builder.command_with_args([
        "/bin/sh",
        "-c",
        "set -m; \
         /bin/sh -c 'printf p >&9; sleep 60' & \
         /usr/bin/setsid /bin/sh -c 'printf s >&9; sleep 60' & \
         /usr/bin/setsid -f /bin/sh -c 'printf d >&9; sleep 60'; \
         ( ( /bin/sh -c 'printf f >&9; sleep 60' & ) & ); \
         exit 0",
    ]);

    let mut handle = builder.build().unwrap().start().unwrap();
    drop(write_fd);

    let mut ready = [0u8; 4];
    let mut filled = 0;
    while filled < ready.len() {
        let count = unsafe {
            libc::read(
                read_fd.as_raw_fd(),
                ready[filled..].as_mut_ptr().cast(),
                ready.len() - filled,
            )
        };
        assert!(count > 0, "descendant readiness pipe closed early");
        filled += count as usize;
    }
    ready.sort_unstable();
    assert_eq!(ready, [b'd', b'f', b'p', b's']);
    assert_eq!(handle.try_wait().unwrap(), None);

    assert_eq!(handle.cancel().unwrap(), 128 + libc::SIGKILL);
    assert_eq!(
        unsafe { libc::read(read_fd.as_raw_fd(), ready.as_mut_ptr().cast(), 1) },
        0,
        "descendant retained inherited fd after terminal completion"
    );
}

#[test]
fn supervised_start_remains_multithread_safe() {
    let mut builder = base_builder();
    builder.command("/bin/true");
    let sandbox = builder.build().unwrap();

    thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    let mut handle = sandbox.start().unwrap();
                    handle.wait().unwrap()
                })
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap(), 0);
        }
    });
}
