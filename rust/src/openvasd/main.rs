// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

#![doc = include_str!("README.md")]

mod api;
#[cfg(test)]
mod api_tests;
mod config;
mod container_image_scanner;
mod crypt;
mod database;
mod json_stream;
mod notus;
mod scans;
mod vts;

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use api::Authentication;
use config::Config;
use database::sqlite;
use scannerlib::utils::version::show_version;

use crate::{
    api::{ApiConfig, ShutdownHandler},
    database::sqlite::DbGuard,
};

/// Initializes all dependencies required to serve the API.
pub async fn init_api(config: Config) -> Result<ApiConfig> {
    // Has to be started before everything else to be able to catch the schedulers first tick
    let shutdown_handler = ShutdownHandler::setup(Duration::from_secs(30))
        .context("failed to setup the shutdown handler")?;

    let notus = notus::init(&config);
    let pool = sqlite::init(&config).await?;
    let (sender, feed) = vts::init(pool.clone(), &config).await;
    let scanner = scans::init(pool.clone(), &config, sender, shutdown_handler.clone()).await?;
    let image_scanner =
        container_image_scanner::init(notus.clone(), config.container_image_scanner.clone())
            .await?;

    // TODO: temporary explicit drop guard until the larger database access refactor
    let guard = if config.storage.to_sqlite_cfg().is_inmemory() {
        Some(DbGuard::new(pool.clone()))
    } else if config.container_image_scanner.database.is_inmemory() {
        Some(DbGuard::new(image_scanner.pool.clone()))
    } else {
        None
    };

    let tls_cfg = config.tls().context("configuration error")?;

    let auth_method = match (
        tls_cfg.client_certs.is_some(),
        config.endpoints.key.is_some(),
    ) {
        (true, true) => {
            tracing::info!("mTLS and api-key configured, favoring mTLS and disabling api-key");
            Authentication::Mtls
        }
        (true, false) => Authentication::Mtls,
        (false, true) => Authentication::ApiKey,
        (false, false) => {
            tracing::warn!("neither api-key nor mTLS configured. Endpoints are not secured.");
            Authentication::Disabled
        }
    };

    if !config.feed.signature_check {
        tracing::warn!(
            "Integrity check for feed has been disabled. Neither hashsums nor GPG signature will get verified."
        )
    }

    Ok(ApiConfig {
        address: config.listener.address,
        auth_method,
        tls_cfg,
        max_requests: config.listener.max_requests,
        api_keys: Arc::new(config.endpoints.key.map(|x| vec![x]).unwrap_or(vec![])),
        feed,
        scanner,
        image_scanner,
        notus,
        enable_additional_routes: config.endpoints.enable_get_scans,
        shutdown_handler,
        _guard: guard,
    })
}

async fn _main() -> Result<i32> {
    let config = Config::load();
    let _guard = config.logging.init();

    show_version("openvasd");
    if config.version {
        return Ok(0);
    }

    let cfg = init_api(config).await?;
    api::run(&cfg).await
}

#[tokio::main]
async fn main() {
    let rc = match _main().await {
        Ok(x) => x,
        Err(error) => {
            panic!("{error}")
        }
    };
    // we call process exit, on return ExitCode it kept lingering.
    // when a task is blocking.
    std::process::exit(rc);
}
