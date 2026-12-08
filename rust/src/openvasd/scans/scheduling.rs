// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use fslock::LockFile;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

use scannerlib::{
    models::{self, FeedType, Scan},
    nasl::{builtin::nasl_std_executor, syntax::Loader},
    openvas::{self, cmd},
    osp,
    scanner::{OpenvasdScanner, ScanResultKind, Scanner},
    utils::scanner_types::{self, ScannerType},
};

use crate::{api::ShutdownHandler, database::sqlite::scan_storage::ScanStorage};
use tokio::{
    sync::mpsc::{self, Sender},
    time::MissedTickBehavior,
};

use crate::{
    config::Config,
    crypt::Crypt,
    database::{
        dao::{Fetch, RetryExec},
        sqlite::{DataBase, results::DBResults, scans::ScanDB, state_change::ScanStateController},
    },
    vts::orchestrator::{self, FeedStatusChange},
};

const LOCK_FILE: &str = "feed-update.lock";

#[derive(Default, Debug)]
struct IsInProgress {
    need_approval_nasl: bool,
    need_approval_advisories: bool,
    approved_nasl: bool,
    approved_advisories: bool,
}

impl IsInProgress {
    fn set_based_on_message(&mut self, msg: &orchestrator::FeedStatusChange) {
        match msg {
            // A new request always needs a new approval. Without resetting `approved_*` a
            // previous sync that failed (and therefore never sent `Synced`) would leave the
            // approval set forever, so the request would never be approved again and no scan
            // could be started anymore.
            FeedStatusChange::Need(FeedType::Advisories) => {
                self.need_approval_advisories = true;
                self.approved_advisories = false;
            }
            FeedStatusChange::Need(FeedType::NASL) => {
                self.need_approval_nasl = true;
                self.approved_nasl = false;
            }
            FeedStatusChange::Synced(FeedType::Advisories) => {
                self.need_approval_advisories = false;
                self.approved_advisories = false;
            }
            FeedStatusChange::Synced(FeedType::NASL) => {
                self.need_approval_nasl = false;
                self.approved_nasl = false;
            }
            _ => {
                // ignore products
            }
        }
    }

    fn approve(&mut self) -> Vec<FeedType> {
        let mut result = Vec::with_capacity(2);
        if self.need_approve(&FeedType::NASL) {
            self.approved_nasl = true;
            result.push(FeedType::NASL);
        }
        if self.need_approve(&FeedType::Advisories) {
            self.approved_advisories = true;
            result.push(FeedType::Advisories);
        };
        result
    }

    fn scans_allowed(&self) -> bool {
        !self.need_approval_nasl
            && !self.approved_nasl
            && !self.need_approval_advisories
            && !self.approved_advisories
    }

    fn is_feed_sync_in_progress(&self) -> bool {
        !self.scans_allowed()
    }

    fn need_approve(&self, ft: &FeedType) -> bool {
        match ft {
            FeedType::Products => false,
            FeedType::Advisories => self.need_approval_advisories && !self.approved_advisories,
            FeedType::NASL => self.need_approval_nasl && !self.approved_nasl,
        }
    }

    fn contains_need(&self) -> bool {
        (self.need_approval_nasl && !self.approved_nasl)
            || (self.need_approval_advisories && !self.approved_advisories)
    }
}

struct ScanScheduler<Scanner, Cryptor> {
    pool: DataBase,
    cryptor: Arc<Cryptor>,
    scanner: Arc<Scanner>,
    max_concurrent_scan: usize,
    // we store the need and allow requests in the case of a feed sync
    //
    // On need we know that we actually need to send the allows because we waited for the scans to
    // finish. One allow we just wait for synced.
    // We use the fact that we don't handle products as a differentiation between need and allow
    // otherwise we would need to store two separate lists.
    feed_sync_in_progress: Arc<RwLock<IsInProgress>>,
    scan_state: ScanStateController,
    lock_file_dir: String,
}

#[derive(Debug)]
pub enum Message {
    Start(String),
    // On Stop we also delete
    Stop(String),
}

#[derive(Debug, thiserror::Error)]
enum LockFileError {
    #[error("Unable to open feed update lock file {path}: {source}")]
    Open {
        path: String,
        source: std::io::Error,
    },
    #[error("Unable to check feed update lock file {path}: {source}")]
    TryLock {
        path: String,
        source: std::io::Error,
    },
    #[error("Unable to unlock feed update lock file {path}: {source}")]
    Unlock {
        path: String,
        source: std::io::Error,
    },
}

impl<T, C> ScanScheduler<T, C> {
    /// Should be called on restart if the application crashed while there were running scans.
    ///
    /// This is to safe guard against ghost scans that will never finish.
    async fn running_to_failed(&self) -> anyhow::Result<()> {
        let affected = self
            .scan_state
            .change_state_all("running", "failed")
            .await?;

        if affected > 0 {
            tracing::warn!(
                scans_failed = affected,
                "Set scans to failed from previous runs."
            );
        }
        Ok(())
    }

    async fn scan_to_requested(&self, id: i64) -> anyhow::Result<()> {
        self.scan_state
            .change_state(id, "stored", "requested")
            .await?;
        self.scan_state
            .change_state(id, "stopped", "requested")
            .await?;

        Ok(())
    }

    async fn scan_running_to_failed(&self, id: i64, reason: &str) -> anyhow::Result<()> {
        let changed = self
            .scan_state
            .change_state(id, "running", "failed")
            .await?;

        if changed {
            tracing::warn!(id, reason, "Set scan from running to failed.");
        }
        Ok(())
    }

    async fn scan_insert_results(
        &self,
        id: i64,
        results: Vec<models::Result>,
    ) -> anyhow::Result<()> {
        // TODO: maybe better to use i64 in the impl?
        let id: &str = &id.to_string();
        DBResults::new(&self.pool, (id, &results as &[_]))
            .retry_exec()
            .await?;
        Ok(())
    }
}

fn is_file_locked(path: String) -> anyhow::Result<bool> {
    let mut file = LockFile::open(&path).map_err(|source| LockFileError::Open {
        path: path.clone(),
        source,
    })?;

    if file.try_lock().map_err(|source| LockFileError::TryLock {
        path: path.clone(),
        source,
    })? {
        file.unlock()
            .map_err(|source| LockFileError::Unlock { path, source })?;
        Ok(false)
    } else {
        // locked by another process
        Ok(true)
    }
}

impl<SC, C> ScanScheduler<SC, C>
where
    SC: Scanner + Send + Sync + 'static,
    C: Crypt + Send + Sync + 'static,
{
    async fn scan_start(&self, id: i64, scan: Scan) {
        match self.scanner.start_scan(scan).await {
            Ok(()) => {}
            Err(error) => {
                tracing::warn!(id, %error, "Unable to start scan");
                if let Err(error) = self.scan_state.change_state(id, "running", "failed").await {
                    tracing::warn!(
                        id,
                        %error,
                        "Unable to set scan to failed. This scan will be kept in running until restart"
                    );
                }
            }
        }
    }

    async fn fetch_requested(&self) -> anyhow::Result<Vec<i64>> {
        let limit: Option<i64> = if self.max_concurrent_scan > 0 {
            let running = self.scan_state.count_scans_in_state("running").await?;
            Some(if running > self.max_concurrent_scan {
                0
            } else {
                (self.max_concurrent_scan - running) as i64
            })
        } else {
            None
        };
        let ids = self
            .scan_state
            .fetch_scans_in_state("requested", limit)
            .await?;

        Ok(ids)
    }

    async fn is_feed_sync_in_progress(&self) -> bool {
        self.feed_sync_in_progress
            .read()
            .await
            .is_feed_sync_in_progress()
    }

    async fn set_to_running(&self, id: i64) -> anyhow::Result<()> {
        let running = self
            .scan_state
            .change_state(id, "requested", "running")
            .await?;
        let scan = ScanDB::new(&self.pool, (self.cryptor.as_ref(), id))
            .fetch()
            .await?;

        tracing::info!(id, running, "Started scan");

        self.scan_start(id, scan).await;
        Ok(())
    }

    /// Checks for scans that are requested and may start them
    ///
    /// After verifying concurrently running scans it starts a scan when the scan was started
    /// successfully than it sets it to 'running', if the start fails then it sets it to failed.
    ///
    /// In the case that the ScanStarter implementation blocks start_scan is spawned as a
    /// background task.
    async fn requested_to_running(&self) -> anyhow::Result<()> {
        if self.is_feed_sync_in_progress().await {
            tracing::trace!("Skipping to set new scans to running because of feed sync.");
            return Ok(());
        }

        let ids = self.fetch_requested().await?;
        for id in ids {
            // To prevent accidental state change from running -> requested based on an old
            // snapshot we only do a resource when a scan has not already been started.
            if !self.scanner.can_start_scan().await {
                break;
            }

            self.set_to_running(id).await?;
        }

        Ok(())
    }

    async fn scan_import_results(&self, internal_id: i64, scan_id: String) -> anyhow::Result<()> {
        let mut results = match self.scanner.fetch_results(scan_id.clone()).await {
            Ok(x) => x,
            Err(scannerlib::scanner::Error::ScanNotFound(scan_id)) => {
                let reason = format!("Tried to get results of an unknown scan ({scan_id})");
                return self.scan_running_to_failed(internal_id, &reason).await;
            }
            e => e?,
        };

        let kind = self.scanner.scan_result_status_kind();

        self.scan_insert_results(internal_id, results.results)
            .await?;
        let previous_status = self.scan_state.scan_get_status(internal_id).await?;
        let status = match &kind {
            ScanResultKind::StatusOverride => results.status,
            // TODO: refactor on StatusAddition to do that within SQL directly instead of get mut
            ScanResultKind::StatusAddition => {
                results.status.update_with(&previous_status);
                results.status
            }
        };

        self.scan_state
            .scan_update_status(internal_id, &status)
            .await?;
        if status.is_done() {
            tracing::info!(internal_id, scan_id, status=%status.status, "Scan is finished.");
            if let Err(error) = self.scanner_delete_scan(internal_id, scan_id).await {
                tracing::debug!(internal_id, %error, "It may be that the scanner self deleted the scan on finish.");
            }
        }
        Ok(())
    }

    async fn import_results(&self) -> anyhow::Result<()> {
        let scans = self
            .scan_state
            .fetch_scans_in_state("running", None)
            .await?;

        for id in scans {
            let scan_id = ScanDB::new(&self.pool, id).fetch().await?;
            if let Err(error) = self.scan_import_results(id, scan_id).await {
                // we don't return error here as other imports may succeed
                tracing::warn!(id, %error, "Unable to import results of scan.");
            }
        }

        Ok(())
    }

    async fn scanner_delete_scan(&self, internal_id: i64, scan_id: String) -> anyhow::Result<()> {
        tracing::debug!(internal_id, scan_id, "deleting scan from scanner");
        self.scanner.delete_scan(scan_id).await?;
        Ok(())
    }

    async fn scan_stop(&self, id: i64) -> anyhow::Result<()> {
        let scan_id: String = ScanDB::new(&self.pool, id).fetch().await?;

        let current_status = self.scan_state.scan_get_status(id).await?;
        if current_status.is_stopped() {
            tracing::debug!(id, "Scan already stopped");
            return Ok(());
        }

        self.scan_import_results(id, scan_id.clone()).await?;
        self.scanner.stop_scan(scan_id.clone()).await?;
        let changed = self
            .scan_state
            .change_state(id, "running", "stopped")
            .await?;
        tracing::debug!(changed, id, "Changed scan from running to stopped");

        Ok(())
    }

    async fn on_user_action(&self, message: &Message) -> anyhow::Result<()> {
        match message {
            Message::Start(id) => self.scan_to_requested(id.parse()?).await?,
            Message::Stop(id) => self.scan_stop(id.parse()?).await?,
        };
        Ok(())
    }

    async fn on_feed_action(
        &self,
        message: &orchestrator::FeedStatusChange,
    ) -> anyhow::Result<Option<Vec<orchestrator::Allow>>> {
        let msg = message.clone();
        self.feed_sync_in_progress
            .write()
            .await
            .set_based_on_message(&msg);
        let result = match message {
            FeedStatusChange::Need(_) => {
                let count_running: i64 = self.get_running_count().await;
                let is_file_locked = {
                    let mut lockfile = PathBuf::from(self.lock_file_dir.clone());
                    lockfile.push(LOCK_FILE);
                    is_file_locked(lockfile.to_string_lossy().to_string())?
                };
                if self.scan_type() == ScannerType::Openvas && !is_file_locked {
                    Some(self.feed_sync_in_progress.write().await.approve())
                } else if (self.scan_type() == ScannerType::Openvas && is_file_locked)
                    || count_running > 0
                {
                    None
                } else {
                    Some(self.feed_sync_in_progress.write().await.approve())
                }
            }
            FeedStatusChange::Synced(ft) => {
                let scans_allowed = self.feed_sync_in_progress.read().await.scans_allowed();
                tracing::info!(allowing_new_scans=scans_allowed, feed=?ft, "Synchronized");
                None
            }
        };

        Ok(result)
    }

    async fn get_running_count(&self) -> i64 {
        match ScanDB::new(&self.pool, models::Phase::Running)
            .fetch()
            .await
        {
            Ok(x) => x,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "Unable to count running scans, still preventing start of new scans"
                );
                1
            }
        }
    }

    async fn contains_need(&self) -> bool {
        self.feed_sync_in_progress.read().await.contains_need()
    }

    async fn need_to_allow(&self) -> Vec<orchestrator::Allow> {
        self.feed_sync_in_progress.write().await.approve()
    }

    async fn on_schedule(&self) -> anyhow::Result<Vec<orchestrator::Allow>> {
        if self.contains_need().await {
            let count_running = self.get_running_count().await;
            let filelocked = {
                let mut lockfile = PathBuf::from(self.lock_file_dir.clone());
                lockfile.push(LOCK_FILE);
                is_file_locked(lockfile.to_string_lossy().to_string())?
            };
            if count_running == 0 || (self.scan_type() == ScannerType::Openvas && !filelocked) {
                return Ok(self.need_to_allow().await);
            }
        }
        self.requested_to_running().await?;
        self.import_results().await?;

        Ok(vec![])
    }

    fn scan_type(&self) -> ScannerType {
        self.scanner.scanner_type()
    }
}

async fn run_scheduler<S, E>(
    check_interval: std::time::Duration,
    scheduler: ScanScheduler<S, E>,
    feed: orchestrator::Communicator,
    shutdown_handler: ShutdownHandler,
) -> anyhow::Result<mpsc::Sender<Message>>
where
    S: Scanner + Send + Sync + 'static,
    E: Crypt + Send + Sync + 'static,
{
    // happens when openvasd was killed when scans did still run
    if let Err(error) = scheduler.running_to_failed().await {
        tracing::warn!(%error, "Unable to set not stopped runs from a previous session to failed.")
    }
    let mut interval = tokio::time::interval(check_interval);
    // The default on missed ticks is bursted. Which means when a tick was missed instead of
    // ticking in the interval after the new time it is immediately triggering missed ticks
    // resulting in immediately calling scheduler.on_schedule. What we would rather do on a missed
    // tick is waiting for that interval until we check again.
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (sender, mut recv) = mpsc::channel(10);

    let handle = tokio::spawn(async move {
        let send_allow = async |msgs: Vec<orchestrator::Allow>| {
            for msg in msgs {
                tracing::debug!(feed_type=?msg, "Sending feed sync allow.");
                feed.approve(msg).await?;
            }
            Ok::<(), orchestrator::CommunicationIssues>(())
        };
        loop {
            tokio::select! {
                Some(msg) = feed.receive_state_changes() => {
                    match scheduler.on_feed_action(&msg).await {
                        Ok(Some(msg)) => {
                            if let Err(error) = send_allow(msg).await {
                                tracing::warn!(%error, "Unable to send allow message to orchestrator");
                                break;
                            }
                        }
                        Ok(None) => {},
                        Err(error) =>  tracing::warn!(?msg, %error, "Unable to react on feed message"),
                    }
                }
                Some(msg) = recv.recv() => {
                    if let Err(error) = scheduler.on_user_action(&msg).await {
                        tracing::warn!(?msg, %error, "Unable to react on message");
                    }
                }
                _ = interval.tick() => {
                    match scheduler.on_schedule().await {
                        Err(error) => tracing::warn!(%error, "Unable to schedule"),
                        Ok(msgs) => {
                            if let Err(error) = send_allow(msgs).await {
                                tracing::warn!(%error, "Unable to send allow message to orchestrator");
                                break;
                            }
                        }

                    }
                }
                else => {
                    tracing::debug!("Channel closed, good bye");
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        match handle.await {
            Ok(()) => tracing::error!("Scan scheduler loop stopped unexpectedly"),
            Err(e) if e.is_panic() => {
                let payload = e.into_panic();
                let msg = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("<non-string panic payload>");

                tracing::error!(
                    panic = msg,
                    "Scan scheduler panicked; no scans will be started, stopped or have results imported until openvasd is restarted"
                );
            }
            // runtime stopped
            Err(e) => {
                tracing::debug!(error = %e, "Scan scheduler task cancelled");
                return;
            }
        }

        tracing::error!("Shutting down openvasd");

        shutdown_handler.manual_shutdown();
    });

    Ok(sender)
}

pub(super) async fn init_with_scanner<E, S>(
    pool: DataBase,
    crypter: Arc<E>,
    config: &Config,
    scanner: S,
    feed: orchestrator::Communicator,
    shutdown_handler: ShutdownHandler,
) -> anyhow::Result<Sender<Message>>
where
    S: Scanner + Send + Sync + 'static,
    E: Crypt + Send + Sync + 'static,
{
    let change_scan_status = ScanStateController::init(pool.clone()).await?;
    let scheduler = ScanScheduler {
        pool,
        cryptor: crypter,
        max_concurrent_scan: config.scheduler.max_queued_scans.unwrap_or(0),
        scanner: Arc::new(scanner),
        feed_sync_in_progress: Arc::new(RwLock::new(IsInProgress::default())),
        scan_state: change_scan_status,
        lock_file_dir: config.feed.lock_file_dir().to_string_lossy().to_string(),
    };

    run_scheduler(
        config.scheduler.check_interval,
        scheduler,
        feed,
        shutdown_handler,
    )
    .await
}

fn openvas_scanner(config: &Config, sudo: bool, redis_url: String) -> openvas::OpenvasScanner {
    openvas::OpenvasScanner::new(
        config.scheduler.min_free_mem,
        None, // cpu_option are not available currently
        sudo,
        redis_url,
        config.scanner.preferences.clone(),
    )
}

pub async fn init<E>(
    pool: DataBase,
    crypter: Arc<E>,
    config: &Config,
    feed_status: orchestrator::Communicator,
    shutdown_handler: ShutdownHandler,
) -> anyhow::Result<Sender<Message>>
where
    E: Crypt + Send + Sync + 'static,
{
    match config.scanner.scanner_type {
        scanner_types::ScannerType::Ospd => {
            //TODO: when in notus don't start scheduler at all
            if !config.scanner.ospd.socket.exists()
                && config.mode != crate::config::Mode::ServiceNotus
            {
                tracing::warn!(
                    "OSPD socket {} does not exist. Some commands will not work until the socket is created!",
                    config.scanner.ospd.socket.display()
                );
            }
            let scanner = osp::OspScanner::new(
                config.scanner.ospd.socket.clone(),
                config.scanner.ospd.read_timeout,
            );
            init_with_scanner(
                pool,
                crypter,
                config,
                scanner,
                feed_status,
                shutdown_handler,
            )
            .await
        }
        scanner_types::ScannerType::Openvas => {
            let redis_url = cmd::get_redis_socket().await;
            let scanner = openvas_scanner(config, cmd::check_sudo(), redis_url);

            init_with_scanner(
                pool,
                crypter,
                config,
                scanner,
                feed_status,
                shutdown_handler,
            )
            .await
        }
        scanner_types::ScannerType::Openvasd => {
            let loader = Loader::from_feed_path(&config.feed.path);
            let executor = nasl_std_executor();
            let notus = config
                .notus
                .url
                .clone()
                .map(scannerlib::nasl::utils::ctx::NotusCtx::Address);
            let storage = ScanStorage::new(
                pool.clone(),
                config.feed.path.clone(),
                config.feed.signature_check,
            );
            let scanner = OpenvasdScanner::new(storage, loader, executor, notus);
            init_with_scanner(
                pool,
                crypter,
                config,
                scanner,
                feed_status,
                shutdown_handler,
            )
            .await
        }
        _ => panic!("Invalid Scanner type"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use scannerlib::{
        models::{self, Status},
        scanner::{self, ScanResults, TestScannerBuilder, preferences::preference::ScanPrefValue},
    };
    use sqlx::query_scalar;

    use super::*;
    use crate::{
        crypt::Crypter,
        database::sqlite::DbGuard,
        scans::tests::{create_test_env, prepare_scans},
    };

    async fn setup_test_env() -> anyhow::Result<(
        ScanScheduler<scanner::TestScanner, Crypter>,
        Vec<i64>,
        DbGuard,
    )> {
        setup_test_env_with_scanner(TestScannerBuilder::default()).await
    }

    async fn setup_test_env_with_scanner(
        builder: TestScannerBuilder,
    ) -> anyhow::Result<(
        ScanScheduler<scanner::TestScanner, Crypter>,
        Vec<i64>,
        DbGuard,
    )> {
        setup_test_env_with_scanner_and_feed_messages(builder, Default::default()).await
    }

    async fn setup_test_env_with_scanner_and_feed_messages(
        builder: TestScannerBuilder,
        feed_changes: IsInProgress,
    ) -> anyhow::Result<(
        ScanScheduler<scanner::TestScanner, Crypter>,
        Vec<i64>,
        DbGuard,
    )> {
        let (config, pool, guard) = create_test_env().await?;
        let scanner = Arc::new(builder.build());
        let cryptor = Arc::new(Crypter::from_config(&config.storage.to_sqlite_cfg(), &pool).await?);

        let change_scan_status = ScanStateController::init(pool.clone()).await?;
        let under_test = ScanScheduler {
            pool: pool.clone(),
            scanner,
            cryptor,
            max_concurrent_scan: 4,
            feed_sync_in_progress: Arc::new(RwLock::new(feed_changes)),
            scan_state: change_scan_status,
            lock_file_dir: String::new(),
        };
        let known_scans = prepare_scans(pool.clone(), &config).await;
        Ok((under_test, known_scans, guard))
    }

    #[test]
    fn openvas_scanner_uses_configured_preferences() {
        let mut config = Config::default();
        config.scanner.preferences = HashMap::from([
            ("safe_checks".to_string(), ScanPrefValue::Bool(false.into())),
            ("plugins_timeout".to_string(), ScanPrefValue::Int(11)),
        ]);

        let scanner = openvas_scanner(&config, false, "redis://localhost".to_string());

        assert_eq!(scanner.scan_preferences(), &config.scanner.preferences);
    }

    #[tokio::test]
    async fn start_scan() -> anyhow::Result<()> {
        let (under_test, known_scans, _guard) = setup_test_env().await?;

        for id in known_scans.iter() {
            under_test
                .on_user_action(&Message::Start(id.to_string()))
                .await?;
        }
        let status: Vec<String> = query_scalar("SELECT status FROM scans")
            .fetch_all(&under_test.pool)
            .await?;
        assert_eq!(status.len(), known_scans.len());
        assert_eq!(
            status.iter().filter(|s| s as &str == "requested").count(),
            status.len()
        );

        Ok(())
    }

    #[tokio::test]
    async fn run_scans() -> anyhow::Result<()> {
        let (under_test, known_scans, _guard) = setup_test_env().await?;

        for id in known_scans.iter() {
            under_test
                .on_user_action(&Message::Start(id.to_string()))
                .await?;
        }
        under_test.on_schedule().await?;
        let status: Vec<String> = query_scalar("SELECT status FROM scans")
            .fetch_all(&under_test.pool)
            .await?;
        assert!(known_scans.len() > under_test.max_concurrent_scan);
        assert_eq!(status.len(), known_scans.len());
        assert_eq!(
            status.iter().filter(|s| s as &str == "running").count(),
            under_test.max_concurrent_scan
        );
        let start_times: Vec<i64> =
            query_scalar("SELECT start_time FROM scans WHERE status = 'running'")
                .fetch_all(&under_test.pool)
                .await?;
        assert_eq!(
            start_times.iter().filter(|x| x > &&0).count(),
            start_times.len()
        );

        Ok(())
    }

    pub(crate) fn scanner_succeeded() -> TestScannerBuilder {
        TestScannerBuilder::new().with_fetch(|id| {
            let results = vec![
                models::Result {
                    id: 0,
                    r_type: models::ResultType::Alarm,
                    ip_address: None,
                    hostname: None,
                    oid: None,
                    port: None,
                    protocol: None,
                    message: None,
                    detail: None,
                },
                models::Result {
                    id: 1,
                    r_type: models::ResultType::Log,
                    ip_address: Some("127.0.0.1".to_string()),
                    hostname: Some("localhost".to_string()),
                    oid: Some("1".to_string()),
                    port: Some(22),
                    protocol: Some(models::Protocol::UDP),
                    message: Some("hooary".to_string()),
                    detail: Some(models::Detail {
                        name: "detail_name".to_string(),
                        value: "detail_value".to_string(),
                        source: models::Source {
                            s_type: "dunno".to_string(),
                            name: "something".to_string(),
                            description: "found something in don't know".to_string(),
                        },
                    }),
                },
            ];

            Ok(ScanResults {
                id: id.to_string(),
                status: Status {
                    status: models::Phase::Succeeded,
                    ..Default::default()
                },
                results,
            })
        })
    }

    #[tokio::test]
    // maybe create a function of that so that it can be used within scans testing
    async fn reflect_status_phase_of_scan() -> anyhow::Result<()> {
        let (under_test, known_scans, _guard) =
            setup_test_env_with_scanner(scanner_succeeded()).await?;

        for id in known_scans.iter() {
            under_test
                .on_user_action(&Message::Start(id.to_string()))
                .await?;
        }
        under_test.on_schedule().await?;
        let status: Vec<String> = query_scalar("SELECT status FROM scans")
            .fetch_all(&under_test.pool)
            .await?;
        assert!(known_scans.len() > under_test.max_concurrent_scan);
        assert_eq!(status.len(), known_scans.len());
        assert_eq!(
            status.iter().filter(|s| s as &str == "succeeded").count(),
            under_test.max_concurrent_scan
        );

        let end_times: Vec<i64> =
            query_scalar("SELECT end_time FROM scans WHERE status = 'succeeded'")
                .fetch_all(&under_test.pool)
                .await?;
        assert_eq!(
            end_times.iter().filter(|x| x > &&0).count(),
            end_times.len()
        );
        let result_count: i64 = query_scalar("SELECT count(*) FROM results")
            .fetch_one(&under_test.pool)
            .await?;
        assert_eq!(result_count, (under_test.max_concurrent_scan * 2) as i64);

        Ok(())
    }

    #[tokio::test]
    async fn run_scans_failure() -> anyhow::Result<()> {
        let (under_test, known_scans, _guard) = setup_test_env_with_scanner(
            TestScannerBuilder::new()
                .with_start(|_| Err(scanner::Error::Connection("nada".to_string()))),
        )
        .await?;

        for id in known_scans.iter() {
            under_test
                .on_user_action(&Message::Start(id.to_string()))
                .await?;
        }
        under_test.on_schedule().await?;
        let status: Vec<String> = query_scalar("SELECT status FROM scans")
            .fetch_all(&under_test.pool)
            .await?;
        assert!(known_scans.len() > under_test.max_concurrent_scan);
        assert_eq!(status.len(), known_scans.len());
        assert_eq!(
            status.iter().filter(|s| s as &str == "failed").count(),
            under_test.max_concurrent_scan
        );

        let end_times: Vec<i64> =
            query_scalar("SELECT end_time FROM scans WHERE status = 'failed'")
                .fetch_all(&under_test.pool)
                .await?;
        assert_eq!(
            end_times.iter().filter(|x| x > &&0).count(),
            end_times.len()
        );

        Ok(())
    }

    #[tokio::test]
    async fn do_not_start_when_scanner_cannot_start_scan() -> anyhow::Result<()> {
        let (under_test, known_scans, _guard) =
            setup_test_env_with_scanner(TestScannerBuilder::new().with_can_start(|| false)).await?;

        for id in known_scans.iter() {
            under_test
                .on_user_action(&Message::Start(id.to_string()))
                .await?;
        }
        let status: Vec<String> = query_scalar("SELECT status FROM scans")
            .fetch_all(&under_test.pool)
            .await?;
        assert_eq!(status.len(), known_scans.len());
        assert_eq!(
            status.iter().filter(|s| s as &str == "requested").count(),
            status.len()
        );

        Ok(())
    }

    #[tokio::test]
    async fn do_not_start_on_feed_sync() -> anyhow::Result<()> {
        let iip = IsInProgress {
            need_approval_nasl: true,
            ..Default::default()
        };
        let (under_test, known_scans, _guard) =
            setup_test_env_with_scanner_and_feed_messages(TestScannerBuilder::new(), iip).await?;

        for id in known_scans.iter() {
            under_test
                .on_user_action(&Message::Start(id.to_string()))
                .await?;
        }
        let status: Vec<String> = query_scalar("SELECT status FROM scans")
            .fetch_all(&under_test.pool)
            .await?;
        assert_eq!(status.len(), known_scans.len());
        assert_eq!(
            status.iter().filter(|s| s as &str == "requested").count(),
            status.len()
        );

        Ok(())
    }

    #[test]
    fn need_after_failed_sync_is_approved_again() {
        let mut iip = IsInProgress::default();
        iip.set_based_on_message(&FeedStatusChange::Need(FeedType::NASL));
        assert_eq!(iip.approve(), vec![FeedType::NASL]);
        assert!(!iip.scans_allowed());

        // The feed update failed, therefore no `Synced` message was sent. The next feed check
        // requests approval again.
        iip.set_based_on_message(&FeedStatusChange::Need(FeedType::NASL));
        assert!(iip.contains_need());
        assert_eq!(iip.approve(), vec![FeedType::NASL]);

        iip.set_based_on_message(&FeedStatusChange::Synced(FeedType::NASL));
        assert!(iip.scans_allowed());
    }
}
