//! An in-memory, single-threaded duplex byte pipe for the async channel tests
//! (test fixture only). Each direction is a shared buffer; a reader with no
//! data returns Pending and is woken by the next write or by close.
#![allow(dead_code, clippy::expect_used, clippy::unwrap_used, missing_docs)]

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use futures::io::{AsyncRead, AsyncWrite};

#[derive(Default)]
struct Half {
    buf: VecDeque<u8>,
    closed: bool,
    waker: Option<Waker>,
}

pub struct End {
    rx: Arc<Mutex<Half>>,
    tx: Arc<Mutex<Half>>,
    /// Every byte this end wrote, for "what did the wire see" assertions.
    pub sent: Arc<Mutex<Vec<u8>>>,
}

pub fn duplex() -> (End, End) {
    let a = Arc::new(Mutex::new(Half::default()));
    let b = Arc::new(Mutex::new(Half::default()));
    (
        End {
            rx: a.clone(),
            tx: b.clone(),
            sent: Arc::default(),
        },
        End {
            rx: b,
            tx: a,
            sent: Arc::default(),
        },
    )
}

impl AsyncRead for End {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut h = self.rx.lock().unwrap();
        if h.buf.is_empty() {
            if h.closed {
                return Poll::Ready(Ok(0));
            }
            h.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = out.len().min(h.buf.len());
        for (i, b) in h.buf.drain(..n).enumerate() {
            out[i] = b;
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for End {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Accept at most 7 bytes per call, so partial writes are exercised.
        let n = data.len().min(7);
        let mut h = self.tx.lock().unwrap();
        h.buf.extend(&data[..n]);
        self.sent.lock().unwrap().extend_from_slice(&data[..n]);
        if let Some(w) = h.waker.take() {
            w.wake();
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut h = self.tx.lock().unwrap();
        h.closed = true;
        if let Some(w) = h.waker.take() {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}
