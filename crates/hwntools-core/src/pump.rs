//! Background readers for the tube transports (TCP sockets and process pipes).
//!
//! A [`Pump`] owns a thread that reads from a blocking stream into a bounded queue; callers
//! take bytes out with a timeout. This gives every platform the same timeout semantics
//! without `select()` (which does not work on Windows pipes), and the bound keeps a device
//! that floods the line from filling the host's memory: once the queue is full the thread
//! stops reading and the sender is slowed down by the transport's own flow control.

use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// How many bytes the reader thread queues before it waits for the caller.
pub const QUEUE_LIMIT: usize = 1 << 20;
const READ_SIZE: usize = 64 * 1024;

/// Why a [`Pump::recv`] returned no data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// The other side closed the stream.
    Eof,
    /// Reading failed; the message of the I/O error.
    Error(String),
    /// [`Pump::close`] was called.
    Closed,
}

#[derive(Default)]
struct State {
    queue: Vec<u8>,
    start: usize,
    end: Option<End>,
    closed: bool,
}

impl State {
    fn queued(&self) -> usize {
        self.queue.len() - self.start
    }
}

struct Shared {
    state: Mutex<State>,
    /// Signalled when data or the end arrives.
    data: Condvar,
    /// Signalled when the caller made room in the queue, or on close.
    room: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // The lock only guards plain data; a panic elsewhere cannot leave it inconsistent.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A reader thread plus the queue it fills.
pub struct Pump {
    shared: Arc<Shared>,
}

impl Pump {
    /// Start a thread named `name` that reads `reader` until the end of the stream, an error
    /// or [`Pump::close`].
    pub fn spawn<R: Read + Send + 'static>(mut reader: R, name: &str) -> std::io::Result<Pump> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            data: Condvar::new(),
            room: Condvar::new(),
        });
        let theirs = Arc::clone(&shared);
        thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let mut chunk = vec![0u8; READ_SIZE];
                loop {
                    {
                        let mut st = theirs.lock();
                        while st.queued() >= QUEUE_LIMIT && !st.closed {
                            st = theirs.room.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        if st.closed {
                            return;
                        }
                    }
                    let got = match reader.read(&mut chunk) {
                        Ok(0) => Err(End::Eof),
                        Ok(n) => Ok(n),
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => Err(End::Error(e.to_string())),
                    };
                    let mut st = theirs.lock();
                    match got {
                        Ok(n) => {
                            if st.start > 0 && st.start >= st.queued() {
                                let start = st.start;
                                st.queue.drain(..start);
                                st.start = 0;
                            }
                            st.queue.extend_from_slice(&chunk[..n]);
                            theirs.data.notify_all();
                        }
                        Err(end) => {
                            st.end = Some(end);
                            theirs.data.notify_all();
                            return;
                        }
                    }
                }
            })?;
        Ok(Pump { shared })
    }

    /// Up to `numb` bytes, waiting at most `timeout` (`None`: no limit) for the first one.
    /// `Ok` with no bytes means the timeout passed. Data that arrived before the end of the
    /// stream is returned first; after that every call reports the end.
    pub fn recv(&self, numb: usize, timeout: Option<Duration>) -> Result<Vec<u8>, End> {
        let deadline = timeout.map(|t| Instant::now().checked_add(t));
        let mut st = self.shared.lock();
        loop {
            if st.closed {
                return Err(End::Closed);
            }
            let queued = st.queued();
            if queued > 0 {
                let n = numb.min(queued);
                let out = st.queue[st.start..st.start + n].to_vec();
                st.start += n;
                if st.start == st.queue.len() {
                    st.queue.clear();
                    st.start = 0;
                }
                self.shared.room.notify_all();
                return Ok(out);
            }
            if let Some(end) = &st.end {
                return Err(end.clone());
            }
            if numb == 0 {
                return Ok(Vec::new());
            }
            st = match deadline {
                // No timeout, or one too far away to represent.
                None | Some(None) => self.shared.data.wait(st).unwrap_or_else(|e| e.into_inner()),
                Some(Some(at)) => {
                    let now = Instant::now();
                    if now >= at {
                        return Ok(Vec::new());
                    }
                    self.shared
                        .data
                        .wait_timeout(st, at - now)
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
            };
        }
    }

    /// Stop: pending and later [`Pump::recv`] calls return [`End::Closed`]. The thread exits
    /// at its next read that returns (close the stream itself to make that happen now).
    pub fn close(&self) {
        let mut st = self.shared.lock();
        st.closed = true;
        st.queue = Vec::new();
        st.start = 0;
        self.shared.data.notify_all();
        self.shared.room.notify_all();
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.close();
    }
}

/// Convert a timeout in seconds as Python passes it (`None`, negative, NaN, huge) into what
/// [`Pump::recv`] takes.
pub fn timeout_from_secs(secs: Option<f64>) -> Option<Duration> {
    let s = secs?;
    if s.is_nan() || s <= 0.0 {
        return Some(Duration::ZERO);
    }
    Duration::try_from_secs_f64(s).ok()
}

/// Take ownership of a connected TCP socket given as an OS handle (a file descriptor on
/// Unix, a `SOCKET` on Windows).
///
/// # Safety
/// `handle` must be an open, connected TCP socket that nothing else will close.
pub unsafe fn tcp_from_raw(handle: i64) -> std::io::Result<TcpStream> {
    #[cfg(unix)]
    let stream = {
        use std::os::fd::FromRawFd;
        let fd = i32::try_from(handle)
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "bad socket handle"))?;
        TcpStream::from_raw_fd(fd)
    };
    #[cfg(windows)]
    let stream = {
        use std::os::windows::io::FromRawSocket;
        TcpStream::from_raw_socket(handle as u64)
    };
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// A duplicate of an OS handle for the reading end of a pipe (a file descriptor on Unix, a
/// `HANDLE` on Windows), as a file the caller owns. The original stays open.
///
/// # Safety
/// `handle` must be open for the duration of the call.
pub unsafe fn dup_pipe(handle: i64) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    let owned = {
        use std::os::fd::BorrowedFd;
        let fd = i32::try_from(handle)
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "bad pipe handle"))?;
        if fd < 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "bad pipe handle",
            ));
        }
        BorrowedFd::borrow_raw(fd).try_clone_to_owned()?
    };
    #[cfg(windows)]
    let owned = {
        use std::os::windows::io::{BorrowedHandle, RawHandle};
        BorrowedHandle::borrow_raw(handle as isize as RawHandle).try_clone_to_owned()?
    };
    Ok(std::fs::File::from(owned))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use std::net::TcpListener;

    #[test]
    fn reads_then_reports_eof() {
        let p = Pump::spawn(Cursor::new(b"hello".to_vec()), "t").unwrap();
        assert_eq!(p.recv(3, None).unwrap(), b"hel");
        assert_eq!(p.recv(100, Some(Duration::from_secs(1))).unwrap(), b"lo");
        assert_eq!(p.recv(1, None), Err(End::Eof));
        assert_eq!(p.recv(1, Some(Duration::ZERO)), Err(End::Eof));
    }

    #[test]
    fn times_out_and_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let p = Pump::spawn(server.try_clone().unwrap(), "t").unwrap();
        let t0 = Instant::now();
        assert_eq!(p.recv(10, Some(Duration::from_millis(50))).unwrap(), b"");
        assert!(t0.elapsed() >= Duration::from_millis(40));
        assert_eq!(p.recv(10, Some(Duration::ZERO)).unwrap(), b"");
        client.write_all(b"ping").unwrap();
        assert_eq!(p.recv(10, Some(Duration::from_secs(5))).unwrap(), b"ping");
        p.close();
        assert_eq!(p.recv(10, None), Err(End::Closed));
        server.shutdown(std::net::Shutdown::Both).unwrap();
    }

    #[test]
    fn queue_is_bounded() {
        let data = vec![7u8; 3 * QUEUE_LIMIT];
        let p = Pump::spawn(Cursor::new(data), "t").unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(p.shared.lock().queued() <= QUEUE_LIMIT + READ_SIZE);
        let mut total = 0;
        loop {
            match p.recv(1 << 16, None) {
                Ok(v) => total += v.len(),
                Err(End::Eof) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert_eq!(total, 3 * QUEUE_LIMIT);
    }

    #[test]
    fn timeouts_from_python() {
        assert_eq!(timeout_from_secs(None), None);
        assert_eq!(timeout_from_secs(Some(-1.0)), Some(Duration::ZERO));
        assert_eq!(timeout_from_secs(Some(f64::NAN)), Some(Duration::ZERO));
        assert_eq!(timeout_from_secs(Some(f64::INFINITY)), None);
        assert_eq!(
            timeout_from_secs(Some(0.5)),
            Some(Duration::from_millis(500))
        );
    }
}
