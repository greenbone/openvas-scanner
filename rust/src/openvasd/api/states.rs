//! Application states held by the API.
//!
//! This module contains access points for all stateful operations that either require the
//! [`Feed`] or the [`Scanner`](ScannerBridge) exposed to the API endpoints.
#![allow(clippy::result_large_err)]
use std::sync::{Arc, RwLock, RwLockReadGuard};

use crate::api::{error::ApiError, stream::StreamResult};
// use crate::container_image_scanner::DBScan;
use crate::database::dao::{Fetch, StreamFetch};
use crate::database::sqlite::SqliteDatabase;
use crate::database::sqlite::results::DBResults;
use crate::scans::scheduling::{self, Message};
use crate::vts::PluginFetcher;

use futures::{StreamExt, TryStreamExt};
use scannerlib::models::{self, FeedState, Phase, VTData};
use tokio::sync::mpsc::Sender;

/// Feed access point.
#[derive(Clone)]
pub struct Feed {
    /// Storage independent plugin fetcher.
    fetcher: Arc<Box<dyn PluginFetcher + Send + Sync + 'static>>,
    /// Current feed state.
    feed_state: Arc<RwLock<FeedState>>,
}

impl Feed {
    pub fn new<F>(fetcher: F, feed_state: Arc<RwLock<FeedState>>) -> Self
    where
        F: PluginFetcher + Send + Sync + 'static,
    {
        Self {
            fetcher: Arc::new(Box::new(fetcher)),
            feed_state,
        }
    }

    /// Fetches all oids present in the feed and returns it as a JsonStream.
    pub fn get_oids(&self) -> Result<StreamResult<String, ApiError>, ApiError> {
        if matches!(*self.state(), FeedState::Synced(_, _)) {
            Ok(Box::pin(
                self.fetcher
                    .get_oids()
                    .map(|x| x.map_err(ApiError::VtsError)),
            ))
        } else {
            Err(ApiError::FeedNotSynced)
        }
    }

    /// Fetches all vts present in the feed and returns it as a JsonStream.
    pub fn get_vts(&self) -> Result<StreamResult<VTData, ApiError>, ApiError> {
        if matches!(*self.state(), FeedState::Synced(_, _)) {
            Ok(Box::pin(
                self.fetcher
                    .get_vts()
                    .map(|x| x.map_err(ApiError::VtsError)),
            ))
        } else {
            Err(ApiError::FeedNotSynced)
        }
    }

    /// Reads the current feed state.
    pub fn state(&self) -> RwLockReadGuard<'_, FeedState> {
        self.feed_state
            .read()
            .expect("failed to acquire feed state read lock")
    }
}

/// Unified bridge between the API and either the container image scanner or normal scanner.
#[derive(Clone)]
pub struct ScannerBridge {
    /// Database to save scan data into.
    pub db: Arc<SqliteDatabase>,
    /// Scheduler to start or stop scans. Not used by the container image scanner.
    pub scheduler: Option<Sender<Message>>,
}

impl ScannerBridge {
    pub fn new(db: Arc<SqliteDatabase>, scheduler: Option<Sender<Message>>) -> Self {
        Self { db, scheduler }
    }

    /// Returns whether the bridge is towards a scanner or container image scanner
    pub fn is_container_image_scanner(&self) -> bool {
        self.scheduler.is_none()
    }

    /// Posts a given scan without starting it.
    pub async fn post_scan(&self, client_id: &str, scan: &models::Scan) -> anyhow::Result<i64> {
        let mut tx = self.db.tx().await?;
        let id = if self.is_container_image_scanner() {
            self.db.insert_scan(&mut tx, client_id, scan).await
        } else {
            unimplemented!();
            // ScanDB::new(&self.pool, (self.crypter.as_ref(), client_id, scan))
            //     .exec()
            //     .await
            //     .map(|_| ())
            Ok(1)
        };
        tx.commit().await?;
        id
    }

    /// Gets all scans owned by the `client_id` and returns a streamed list of their ids.
    pub async fn get_scans(&self, client_id: String) -> StreamResult<String, ApiError> {
        unimplemented!();
        // Box::pin(
        //     if self.is_container_image_scanner() {
        //         DBScan::new(&self.pool, client_id).stream_fetch()
        //     } else {
        //         ScanDB::new(&self.pool, client_id).stream_fetch()
        //     }
        //     .map_err(|e| e.into()),
        // )
    }

    /// Gets a scan with a given `scan_id` owned by the client with the given `client_id`.
    pub async fn get_scan(&self, client_id: &str, scan_id: &str) -> Result<models::Scan, ApiError> {
        let mut r_tx = self.db.pool().begin().await.unwrap();

        let scan = if self.is_container_image_scanner() {
            self.db
                .get_scan(
                    &mut r_tx,
                    (client_id.to_string(), scan_id.to_string()).into(),
                )
                .await
                .unwrap()
        } else {
            self.db
                .get_cis_scan(
                    &mut r_tx,
                    (client_id.to_string(), scan_id.to_string()).into(),
                )
                .await
                .unwrap()
        };
        r_tx.commit().await.unwrap();

        Ok(scan)
    }

    /// Gets the current status of a scan with a given `scan_id`.
    pub async fn get_scan_status(
        &self,
        client_id: &str,
        scan_id: &str,
    ) -> Result<models::Status, ApiError> {
        let mut conn = self.db.conn().await.unwrap();
        let oid = self
            .db
            .id_to_oid(&mut conn, (client_id.to_string(), scan_id.to_string()))
            .await
            .unwrap();
        let status = self.db.scan_get_status(&mut conn, oid).await.unwrap();
        Ok(status)
    }

    /// Deletes the scan with the given `scan_id` if it is not currently running.
    pub async fn delete_scan(&self, client_id: &str, scan_id: &str) -> Result<(), ApiError> {
        let mut tx = self.db.tx().await.unwrap();
        let oid = self
            .db
            .id_to_oid(&mut tx, (client_id.to_string(), scan_id.to_string()))
            .await
            .unwrap();

        let status = self.db.scan_get_status(&mut tx, oid).await.unwrap();

        let res = if !status.is_running() {
            self.db.delete_scan(&mut tx, oid).await.unwrap();
            Ok(())
        } else {
            Err(ApiError::ScanRunning)
        };

        tx.commit().await.unwrap();
        res
    }

    /// Schedules a scan to either stop or start.
    pub async fn schedule_scan(
        &self,
        client_id: &str,
        scan_id: &str,
        action: models::Action,
    ) -> Result<(), ApiError> {
        let mut tx = self.db.tx().await.unwrap();

        let oid = self
            .db
            .id_to_oid(&mut tx, (client_id.to_string(), scan_id.to_string()))
            .await
            .unwrap();
        let status = self.db.scan_get_status(&mut tx, oid).await.unwrap();

        let msg = match action {
            models::Action::Start => match status.status {
                Phase::Succeeded => Err("scan is already completed"),
                Phase::Requested => Err("scan is already requested"),
                Phase::Running => Err("scan is already running"),
                Phase::Failed => Err("scan is already failed"),
                Phase::Stored | Phase::Stopped => {
                    Ok(scheduling::Message::Start(scan_id.to_string()))
                }
            },
            models::Action::Stop => match status.status {
                Phase::Succeeded => Err("scan is already completed"),
                Phase::Failed => Err("scan is already failed"),
                Phase::Stored | Phase::Stopped => Err("scan is not running"),
                Phase::Requested | Phase::Running => {
                    Ok(scheduling::Message::Stop(scan_id.to_string()))
                }
            },
        };

        match msg {
            Ok(msg) => {
                if let Some(ref scheduler) = self.scheduler {
                    scheduler.send(msg).await.map_err(|e| e.into())
                } else {
                    unimplemented!();
                    // DBScan::new(&self.pool, (id, action))
                    //     .retry_exec()
                    //     .await
                    //     .map_err(|e| e.into())
                }
            }
            Err(e) => {
                tracing::warn!(id = scan_id, "{e}");
                Ok(())
            }
        }
    }

    /// Gets a single result from a given scans list of results.
    pub async fn get_scan_result(
        &self,
        client_id: &str,
        scan_id: &str,
        result_id: usize,
    ) -> Result<models::Result, ApiError> {
        unimplemented!()
        // let id = self.get_scan_id(client_id, scan_id).await?.to_string();

        // DBResults::new(&self.pool, (id, result_id))
        //     .fetch()
        //     .await
        //     .map_err(|e| e.into())
    }

    /// Gets all results of a given scan.
    ///
    /// The results are progressively filled as the scan is running.
    pub async fn get_scan_results(
        &self,
        client_id: &str,
        scan_id: &str,
        start: Option<usize>,
        end: Option<usize>,
    ) -> Result<StreamResult<models::Result, ApiError>, ApiError> {
        unimplemented!()
        // let id = self.get_scan_id(client_id, scan_id).await?.to_string();

        // let results = DBResults::new(&self.pool, (id, start, end))
        //     .stream_fetch()
        //     .map_err(|e| e.into());
        // Ok(Box::pin(results))
    }
}
