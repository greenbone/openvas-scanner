// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

//! Scanner HTTP REST API.
//!
//! This module contains all logic required to run an `axum` based HTTP API and communicate with the
//! `Scanner` and `Notus` to perform various scan operations.
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use crate::config;
use crate::database::sqlite::DbGuard;

use axum_server::{
    Handle,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use libc::{SIGINT, SIGQUIT, SIGTERM};
use mtls::MtlsAcceptor;
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use signal::unix::{SignalKind, signal};
use tokio::{signal, sync::RwLock, time::timeout};

pub mod states;
pub mod stream;
pub use auth::Authentication;

mod auth;
pub mod error;
mod mtls;
mod router;
pub mod routes;

/// The current API version.
pub const API_VERSION: &str = "1";
pub type InternalIdentifier = String;

/// Signal and manual shutdown handler.
///
/// Used in combination with a [`Handle`] to perform a graceful shutdown for both extern signals
/// `SIGINT`, `SIGTERM` and `SIGQUIT`, as well as from the internal scheduler.
///
/// A special case is `SIGHUP`, which is triggered when the controlling terminal is closed.
/// Instead of causing a shutdown as well it is being ignored forcing the scanner to keep running.
#[derive(Clone)]
pub struct ShutdownHandler {
    pub handle: Handle<SocketAddr>,
    pub signal: Arc<OnceLock<i32>>,
    timeout: Duration,
}

impl ShutdownHandler {
    pub fn setup(timeout: Duration) -> anyhow::Result<Self> {
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigquit = signal(SignalKind::quit())?;
        let mut sighup = signal(SignalKind::hangup())?;

        let this = Self {
            handle: Handle::new(),
            signal: Arc::default(),
            timeout,
        };
        let s = this.clone();
        tokio::spawn(async move {
            let sig = loop {
                tokio::select! {
                    _ = sigint.recv()  => break SIGINT,
                    _ = sigterm.recv() => break SIGTERM,
                    _ = sigquit.recv() => break SIGQUIT,
                    _ = sighup.recv()  => tracing::info!("Ignoring SIGHUP signal."),
                }
            };
            tracing::info!(signal = sig, "Exit based on signal.");
            let _ = s.signal.set(sig);
            s.handle.graceful_shutdown(Some(s.timeout));
        });
        Ok(this)
    }

    /// SignalHandler without signal handler for testing since cargo test runs all tests
    /// in a single process
    #[cfg(test)]
    pub fn setup_without_signals(timeout: Duration) -> Self {
        Self {
            handle: Handle::new(),
            signal: Arc::default(),
            timeout,
        }
    }

    /// Issues a manual shutdown from an internal component like the scheduler
    pub fn manual_shutdown(&self) {
        let _ = self.signal.set(SIGTERM);
        self.handle.graceful_shutdown(Some(self.timeout));
    }
}

/// Main API configuration.
pub struct ApiConfig {
    /// Address to listen on.
    pub address: SocketAddr,
    /// Enabled authentication method, either `mTLS`, `api-key` or `disabled`.
    pub auth_method: Authentication,
    /// TLS server and mTLS config.
    pub tls_cfg: config::Tls,
    /// Max concurrent requests.
    pub max_requests: usize,
    /// List of valid api keys.
    pub api_keys: Arc<Vec<String>>,
    /// Feed database fetcher, redis or sqlite.
    pub feed: states::Feed,
    /// Scanner access point.
    pub scanner: states::ScannerBridge,
    /// Container image scanner access point.
    pub image_scanner: states::ScannerBridge,
    /// Notus products.
    pub notus: Arc<RwLock<scannerlib::notus::Notus>>,
    /// Enables the `GET /scans` and `GET /container-image-scanner` routes.
    pub enable_additional_routes: bool,
    /// Intercepts unix signals and issues a graceful shutdown
    pub shutdown_handler: ShutdownHandler,
    /// Drop guard to guarantee inmemory database deletion
    // TODO: temporary placement until the larger database access refactor
    pub _guard: Option<DbGuard>,
}

/// Main API entry point.
///
/// Configures the underlying TCP/TLS sockets and serves the REST API via [`axum`].
pub async fn run(cfg: &ApiConfig) -> anyhow::Result<i32> {
    let app = router::create_router(cfg);

    match (cfg.tls_cfg.certs.as_ref(), cfg.tls_cfg.key.as_ref()) {
        // Enable TLS if a certificate and key is present
        (Some(cert_path), Some(key_path)) => {
            let server_cert = CertificateDer::from_pem_file(cert_path)?;
            let server_key = PrivateKeyDer::from_pem_file(key_path)?;

            if CryptoProvider::get_default().is_none() {
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            }

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let builder = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?;

            let mut server_config =
                if let Some(client_certs_path) = cfg.tls_cfg.client_certs.as_ref() {
                    let verifier = mtls::create_verifier(client_certs_path)?;
                    builder.with_client_cert_verifier(verifier)
                } else {
                    // No mTLS
                    builder.with_no_client_auth()
                }
                .with_single_cert(vec![server_cert], server_key)?;

            // Enable HTTP2 negotiation
            server_config.alpn_protocols = vec![b"h2".to_vec()];

            let rustls_config = RustlsConfig::from_config(Arc::new(server_config));

            // Whether or not mTLS authentication is actually performed is configured in the
            // rustls_config earlier.
            let acceptor = MtlsAcceptor::new(RustlsAcceptor::new(rustls_config));

            tracing::info!("listening on https://{}", cfg.address);

            // Start with TLS and HTTP2
            axum_server::bind(cfg.address)
                .acceptor(acceptor)
                .handle(cfg.shutdown_handler.handle.clone())
                .serve(app.into_make_service())
                .await?;
        }
        (None, None) => {
            tracing::info!("listening on http://{}", cfg.address);

            // Start without TLS and with HTTP1.1
            axum_server::bind(cfg.address)
                .handle(cfg.shutdown_handler.handle.clone())
                .serve(app.into_make_service())
                .await?;
        }
        _ => {
            panic!("both a server cert and key file are required");
        }
    };

    // Gracefully shutdown the database pools
    const DB_TIMEOUT: Duration = Duration::from_secs(10);
    if timeout(DB_TIMEOUT, cfg.scanner.pool.close()).await.is_err() {
        tracing::warn!("Scanner DB pool shutdown timed out");
    }
    if timeout(DB_TIMEOUT, cfg.image_scanner.pool.close())
        .await
        .is_err()
    {
        tracing::warn!("Container-image-scanner DB pool shutdown timed out");
    }

    // A non-error termination of axum_serve::serve can only be triggered by a signal
    // Signal based linux exit codes are defined as 128 + signal number
    cfg.shutdown_handler
        .signal
        .get()
        .map(|s| 128 + s)
        .ok_or_else(|| anyhow::anyhow!("server stopped without a signal"))
}

#[cfg(test)]
pub(super) mod tests {
    use axum::{
        body::Body,
        http::{Request, header::*},
    };

    use std::fmt::Debug;

    use axum::response::Response;
    use tower::{Service, ServiceExt};

    pub async fn send_request<S>(router: &mut S, request: Request<Body>) -> Response<Body>
    where
        S: Service<Request<Body>, Response = Response<Body>>,
        S::Error: Debug,
    {
        router.ready().await.unwrap().call(request).await.unwrap()
    }

    pub fn json_request<T: serde::Serialize>(
        method: &str,
        uri: &str,
        payload: &T,
    ) -> Request<Body> {
        let body_bytes = serde_json::to_vec(payload).expect("Failed to serialize json payload");

        Request::builder()
            .method(method)
            .uri(uri)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Body::from(body_bytes))
            .expect("failed to create valid HTTP request")
    }
}
