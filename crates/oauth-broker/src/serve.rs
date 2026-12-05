//! HTTP/1.1 accept loop used by both listeners.
//!
//! `axum::serve` puts no bound on how long a peer may hold a connection without sending
//! a request, and on these listeners every peer is unauthenticated until its request head
//! has been read. This loop is the same shape — accept, serve, drain on shutdown — with
//! that one bound added: a connection that has not delivered a complete request head
//! within [`HEADER_READ_TIMEOUT`] is closed. The clock also runs between keep-alive
//! requests, so it doubles as the idle timeout.
//!
//! What it deliberately does not do: terminate TLS, speak HTTP/2, or cap the number of
//! concurrent connections. Those belong to the network in front of the broker (Tier 3 in
//! `docs/architecture.md`): the listeners are meant for loopback or a private overlay.

use std::io;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// How long a connection may sit without a complete request head (first request or idle
/// keep-alive) before it is closed.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// Serves `router` on `listener` until `shutdown` turns `true` (or its sender is dropped),
/// then stops accepting and waits for in-flight requests to finish.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
    header_read_timeout: Duration,
) -> io::Result<()> {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    let graceful = GracefulShutdown::new();

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown.wait_for(|&stop| stop) => break,
        };
        let stream = match accepted {
            Ok((stream, _peer)) => stream,
            Err(err) => {
                // Per-connection failures are the peer's problem; anything else (typically
                // fd exhaustion) will not clear by retrying in a tight loop.
                if !is_connection_error(&err) {
                    tracing::error!(error = %err, "accept failed; backing off");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let conn = http.serve_connection(
            TokioIo::new(stream),
            TowerToHyperService::new(router.clone()),
        );
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "connection closed with error");
            }
        });
    }

    drop(listener);
    graceful.shutdown().await;
    Ok(())
}

fn is_connection_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}
