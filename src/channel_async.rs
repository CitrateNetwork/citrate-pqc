//! Async adapter for the PQ inner channel over `futures-io` (the traits
//! libp2p streams implement). Feature `async`.
//!
//! [`client`] (the dialer) and [`server`] (the listener) run the handshake on
//! an already authenticated stream and return a [`PqStream`] that seals every
//! write into frames and opens every frame it reads. Data passed to
//! `poll_write` is accepted once it is sealed; call `flush` (or `close`) to
//! push the last frame out.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use futures_io::{AsyncRead, AsyncWrite};
use futures_util::io::{AsyncReadExt, AsyncWriteExt};
use rand_core::OsRng;
use zeroize::Zeroizing;

use super::{
    frame_len, server_respond, ChannelBinding, ClientHandshake, Session, FRAME_HEADER_LEN,
    MAX_FRAME_PLAINTEXT, MSG1_LEN, MSG2_LEN,
};
use crate::PqcError;

/// Runs the dialer side of the handshake on `io`.
pub async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    binding: &ChannelBinding,
) -> Result<PqStream<S>, PqcError> {
    let (hs, msg1) = ClientHandshake::start(&mut OsRng)?;
    io.write_all(&msg1)
        .await
        .map_err(|_| PqcError::Policy(IO))?;
    io.flush().await.map_err(|_| PqcError::Policy(IO))?;
    let mut msg2 = vec![0u8; MSG2_LEN];
    io.read_exact(&mut msg2)
        .await
        .map_err(|_| PqcError::Policy(IO))?;
    Ok(PqStream::new(io, hs.finish(binding, &msg2)?))
}

/// Runs the listener side of the handshake on `io`.
pub async fn server<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    binding: &ChannelBinding,
) -> Result<PqStream<S>, PqcError> {
    let mut msg1 = vec![0u8; MSG1_LEN];
    io.read_exact(&mut msg1)
        .await
        .map_err(|_| PqcError::Policy(IO))?;
    let (msg2, session) = server_respond(binding, &msg1, &mut OsRng)?;
    io.write_all(&msg2)
        .await
        .map_err(|_| PqcError::Policy(IO))?;
    io.flush().await.map_err(|_| PqcError::Policy(IO))?;
    Ok(PqStream::new(io, session))
}

const IO: &str = "pq-inner handshake i/o failed";

/// A stream whose bytes travel as PQ inner frames.
pub struct PqStream<S> {
    io: S,
    session: Session,
    /// Bytes of the frame being read (header, then body).
    rframe: Vec<u8>,
    /// Opened plaintext not yet returned, and how much of it was returned.
    rplain: Zeroizing<Vec<u8>>,
    rpos: usize,
    /// A sealed frame not yet fully written, and how much of it was written.
    wframe: Vec<u8>,
    wpos: usize,
}

impl<S> core::fmt::Debug for PqStream<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PqStream({:?})", self.session)
    }
}

fn invalid(e: PqcError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl<S> PqStream<S> {
    fn new(io: S, session: Session) -> Self {
        PqStream {
            io,
            session,
            rframe: Vec::new(),
            rplain: Zeroizing::new(Vec::new()),
            rpos: 0,
            wframe: Vec::new(),
            wpos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> PqStream<S> {
    /// Reads into `rframe` until it holds `want` bytes. `Ok(false)` on EOF
    /// before the first byte of a frame (a clean end of stream).
    fn poll_fill(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<io::Result<bool>> {
        let mut chunk = [0u8; 4096];
        while self.rframe.len() < want {
            let need = (want - self.rframe.len()).min(chunk.len());
            let n = ready!(Pin::new(&mut self.io).poll_read(cx, &mut chunk[..need]))?;
            if n == 0 {
                if self.rframe.is_empty() {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "pq-inner stream ended inside a frame",
                )));
            }
            self.rframe.extend_from_slice(&chunk[..n]);
        }
        Poll::Ready(Ok(true))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PqStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.rpos == this.rplain.len() {
            if !ready!(this.poll_fill(cx, FRAME_HEADER_LEN))? {
                return Poll::Ready(Ok(0));
            }
            let mut header = [0u8; FRAME_HEADER_LEN];
            header.copy_from_slice(&this.rframe[..FRAME_HEADER_LEN]);
            let len = frame_len(&header).map_err(invalid)?;
            if !ready!(this.poll_fill(cx, FRAME_HEADER_LEN + len))? {
                return Poll::Ready(Ok(0));
            }
            let pt = this.session.open_frame(&this.rframe).map_err(invalid)?;
            this.rframe.clear();
            this.rplain = pt;
            this.rpos = 0;
        }
        let n = out.len().min(this.rplain.len() - this.rpos);
        out[..n].copy_from_slice(&this.rplain[this.rpos..this.rpos + n]);
        this.rpos += n;
        Poll::Ready(Ok(n))
    }
}

impl<S: AsyncWrite + Unpin> PqStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wframe.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.wframe[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wframe.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PqStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(MAX_FRAME_PLAINTEXT);
        this.wframe = this.session.seal_frame(&data[..n]).map_err(invalid)?;
        this.wpos = 0;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_close(cx)
    }
}
