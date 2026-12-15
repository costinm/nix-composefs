//! Serverless socket activation (`LISTEN_FD` / `LISTEN_FDS`) and idle-exit accept loop.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::fd::{AsFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use anyhow::{ensure, Context, Result};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use rustix::io::{fcntl_getfd, fcntl_setfd, read, write, Errno, FdFlags};
use rustix::net::{accept_with, getsockname, sockopt, AddressFamily, SocketFlags, SocketType};

use super::{serve_stream, ServeOptions};

/// Blocking `Read` + `Write` wrapper around an `OwnedFd` socket/stream descriptor.
pub struct FdStream(pub OwnedFd);

impl FdStream {
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self(self.0.try_clone()?))
    }
}

impl Read for FdStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match read(&self.0, &mut *buf) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Write for FdStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match write(&self.0, buf) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Claim socket-activation listener descriptors from `LISTEN_FD` or
/// `LISTEN_PID`/`LISTEN_FDS` (matching `mesh-init` and `systemd` conventions).
pub fn take_activated_listeners() -> Result<Vec<OwnedFd>> {
    let listen_fd = std::env::var("LISTEN_FD").ok();
    let listen_fds = std::env::var("LISTEN_FDS").ok();
    let listen_pid = std::env::var("LISTEN_PID").ok();

    std::env::remove_var("LISTEN_FD");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDNAMES");

    if let Some(fd_str) = listen_fd {
        let raw: RawFd = fd_str
            .parse()
            .with_context(|| format!("invalid LISTEN_FD {fd_str:?}"))?;
        ensure!(raw >= 3, "invalid LISTEN_FD {raw}: expected >= 3");
        return Ok(vec![adopt_listener_fd(raw)?]);
    }

    let Some(fds_str) = listen_fds else {
        return Ok(Vec::new());
    };
    if let Some(pid_str) = listen_pid {
        let pid: u32 = pid_str
            .parse()
            .with_context(|| format!("invalid LISTEN_PID {pid_str:?}"))?;
        if pid != std::process::id() {
            return Ok(Vec::new());
        }
    }

    let count: usize = fds_str
        .parse()
        .with_context(|| format!("invalid LISTEN_FDS {fds_str:?}"))?;
    ensure!(count <= 1024, "LISTEN_FDS {count} exceeds limit 1024");
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        out.push(adopt_listener_fd(3 + idx as RawFd)?);
    }
    Ok(out)
}

fn adopt_listener_fd(raw: RawFd) -> Result<OwnedFd> {
    // SAFETY: `raw` is claimed once from socket-activation environment variables
    // after removing them so no duplicate ownership can occur.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    prepare_listener_fd(owned)
}

/// Validate a stream socket descriptor, set `FD_CLOEXEC`, and ensure `O_NONBLOCK`.
pub fn prepare_listener_fd(fd: OwnedFd) -> Result<OwnedFd> {
    let _ = fcntl_getfd(&fd).context("invalid listener descriptor")?;
    fcntl_setfd(&fd, FdFlags::CLOEXEC).context("setting FD_CLOEXEC on listener")?;
    let kind = sockopt::socket_type(&fd).context("checking listener socket type")?;
    ensure!(
        kind == SocketType::STREAM,
        "activated listener is not a stream socket ({kind:?})"
    );
    let flags = fcntl_getfl(&fd).context("reading listener file status flags")?;
    if !flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)
            .context("setting O_NONBLOCK on listener")?;
    }
    Ok(fd)
}

/// Return true if `fd` is an AF_UNIX socket descriptor.
pub fn listener_is_unix(fd: &OwnedFd) -> Result<bool> {
    let addr = getsockname(fd).context("inspecting activated listener address family")?;
    Ok(addr.address_family() == AddressFamily::UNIX)
}

struct ActiveState {
    active: usize,
    last_idle: Instant,
}

struct ActiveGuard(Arc<(Mutex<ActiveState>, Condvar)>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        let mut st = self.0 .0.lock().unwrap();
        st.active = st.active.saturating_sub(1);
        if st.active == 0 {
            st.last_idle = Instant::now();
        }
        self.0 .1.notify_all();
    }
}

/// Accept connections across one or more non-blocking stream listeners until
/// `opts.idle_timeout` elapses with zero active sessions.
pub fn serve_listeners(listeners: Vec<OwnedFd>, opts: ServeOptions) -> Result<()> {
    ensure!(!listeners.is_empty(), "no listeners to serve");
    let opts = Arc::new(opts);
    let state = Arc::new((
        Mutex::new(ActiveState {
            active: 0,
            last_idle: Instant::now(),
        }),
        Condvar::new(),
    ));
    let max_connections = opts.max_connections.max(1);

    loop {
        let timeout = {
            let mut st = state.0.lock().unwrap();
            while st.active >= max_connections {
                st = state.1.wait(st).unwrap();
            }
            if st.active > 0 {
                Some(Timespec {
                    tv_sec: 0,
                    tv_nsec: 200_000_000,
                })
            } else if let Some(idle) = opts.idle_timeout {
                let elapsed = Instant::now().saturating_duration_since(st.last_idle);
                if elapsed >= idle {
                    return Ok(());
                }
                let rem = idle - elapsed;
                Some(Timespec {
                    tv_sec: rem.as_secs() as _,
                    tv_nsec: rem.subsec_nanos() as _,
                })
            } else {
                None
            }
        };

        let mut poll_fds: Vec<PollFd<'_>> = listeners
            .iter()
            .map(|fd| PollFd::from_borrowed_fd(fd.as_fd(), PollFlags::IN))
            .collect();

        match poll(&mut poll_fds, timeout.as_ref()) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e).context("polling listener sockets"),
        }

        for (idx, pfd) in poll_fds.iter().enumerate() {
            if !pfd.revents().intersects(PollFlags::IN | PollFlags::ERR | PollFlags::HUP) {
                continue;
            }
            loop {
                match accept_with(&listeners[idx], SocketFlags::CLOEXEC) {
                    Ok(conn) => {
                        let flags = fcntl_getfl(&conn).context("reading accepted socket flags")?;
                        if flags.contains(OFlags::NONBLOCK) {
                            fcntl_setfl(&conn, flags - OFlags::NONBLOCK)
                                .context("clearing O_NONBLOCK on accepted socket")?;
                        }

                        {
                            let mut st = state.0.lock().unwrap();
                            while st.active >= max_connections {
                                st = state.1.wait(st).unwrap();
                            }
                            st.active += 1;
                        }

                        let conn_r = FdStream(conn);
                        let conn_w = conn_r.try_clone().context("cloning accepted socket fd")?;
                        let conn_opts = Arc::clone(&opts);
                        let conn_state = Arc::clone(&state);
                        std::thread::spawn(move || {
                            let _guard = ActiveGuard(conn_state);
                            if let Err(err) = serve_stream(
                                BufReader::new(conn_r),
                                BufWriter::new(conn_w),
                                &conn_opts,
                            ) {
                                eprintln!("composefs-sync session error: {err:#}");
                            }
                        });
                    }
                    Err(Errno::AGAIN) => break,
                    Err(Errno::INTR) => continue,
                    Err(e) => return Err(e).context("accepting connection"),
                }
            }
        }
    }
}
