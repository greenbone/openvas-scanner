// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::BufReader;
use std::sync::RwLock;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use scannerlib::feed::{HashSumFileItem, HashSumNameLoader, check_signature};
use scannerlib::nasl::syntax::Loader;
use scannerlib::notus::advisory_loader;
use scannerlib::openvas::cmd::{get_plugins_folder, get_redis_socket};
use scannerlib::{
    models::{FeedState, FeedType, VTData},
    notus::advisories::VulnerabilityData,
    utils::scanner_types::ScannerType,
};
use walkdir::WalkDir;

use crate::api::{states::Feed, stream::StreamResult};
use crate::config::Config;
pub mod orchestrator;
pub mod redis;
use crate::database::sqlite::SqliteDatabase;
use crate::json_stream;
use crate::vts::orchestrator::WorkerError;

#[derive(Clone, Debug, PartialEq, Eq)]
/// Contains the hash values of the sha256sums for specific feeds
pub struct FeedHash {
    pub hash: String,
    pub path: PathBuf,
    pub typus: FeedType,
}

pub type FeedHashes = (String, String);

fn sumfile_hash<S>(path: S) -> Result<String, scannerlib::feed::VerifyError>
where
    S: AsRef<Path> + Clone + std::fmt::Debug + Sync + Send,
{
    let loader = Loader::from_feed_path(path);
    let verifier = scannerlib::feed::HashSumNameLoader::sha256(&loader)?;
    verifier.sumfile_hash()
}

pub trait Plugin: serde::Serialize {
    fn oid(&self) -> &str;
    fn into_advisory(self) -> Option<VulnerabilityData>
    where
        Self: Sized;
    fn vulnerability_test(&self) -> Option<&VTData>;
    fn hashsum(&self) -> &str;
}

impl Plugin for VTData {
    fn oid(&self) -> &str {
        &self.oid
    }

    fn into_advisory(self) -> Option<VulnerabilityData> {
        None
    }

    fn vulnerability_test(&self) -> Option<&VTData> {
        Some(self)
    }

    fn hashsum(&self) -> &str {
        // This should not be called, as we only need this for
        // storage of the hashsum in redis, where `VTData` is
        // not directly used as a `Plugin`, but instead we use
        // `VTDataMessage`
        unimplemented!()
    }
}

impl Plugin for VulnerabilityData {
    fn oid(&self) -> &str {
        &self.adv.oid
    }

    fn into_advisory(self) -> Option<VulnerabilityData> {
        Some(self)
    }

    fn vulnerability_test(&self) -> Option<&VTData> {
        None
    }

    fn hashsum(&self) -> &str {
        ""
    }
}

pub trait PluginFetcher {
    fn get_oids(&self) -> StreamResult<String, WorkerError>;

    fn get_vts(&self) -> StreamResult<VTData, WorkerError>;
}

pub async fn _init<F, W>(
    config: &Config,
    fetcher: F,
    worker: W,
    snapshot: Arc<RwLock<FeedState>>,
) -> (orchestrator::Communicator, Feed)
where
    F: PluginFetcher + Send + Sync + 'static,
    W: orchestrator::Worker + Send + Sync + 'static,
{
    let communicator =
        orchestrator::Orchestrator::init(config.feed.check_interval, snapshot.clone(), worker)
            .await;

    (communicator, Feed::new(fetcher, snapshot))
}

/// Initializes endpoints, spawns background task for feed verification.
pub async fn init(db: Arc<SqliteDatabase>, config: &Config) -> (orchestrator::Communicator, Feed) {
    let snapshot = Arc::new(std::sync::RwLock::new(FeedState::Unknown));
    match config.scanner.scanner_type {
        ScannerType::Openvas => {
            let socket = get_redis_socket().await;
            let plugin_folder = get_plugins_folder().await;
            let fetcher = redis::RedisPluginHandler::new(socket.clone(), plugin_folder);
            let worker = redis::FeedSynchronizer::new(config, socket);
            _init(config, fetcher, worker, snapshot).await
        }
        ScannerType::Ospd => {
            let socket = get_redis_socket().await;
            let plugins_folder = get_plugins_folder().await;
            let fetcher = redis::RedisPluginHandler::new(socket, plugins_folder);
            let worker = crate::database::sqlite::vts::FeedSynchronizer::new(db, config);
            _init(config, fetcher, worker, snapshot).await
        }
        // For OSPD we actually don't need a communicator at all, however as we are facing out OSPD
        // altogether the effort of getting rid of that seems not worth it.
        ScannerType::Openvasd => {
            let fetcher = crate::database::sqlite::vts::SqlPluginStorage::with_plugin_feed(
                db.clone(),
                config.feed.path.clone(),
                config.feed.signature_check,
            );
            let worker = crate::database::sqlite::vts::FeedSynchronizer::new(db, config);
            _init(config, fetcher, worker, snapshot).await
        }
        ScannerType::Lambda => panic!("Invalid Scanner type"),
    }
}

pub trait PluginStorer {
    async fn prepare_feed(&self, hash: &FeedHash) -> Result<(), WorkerError>;
    async fn store_hash(&self, hash: &FeedHash) -> Result<(), WorkerError>;
    async fn store_plugins<T>(&self, hash: &FeedHash, plugin: Vec<T>) -> Result<(), WorkerError>
    where
        T: Plugin + Send + Sync + 'static;
}

pub(crate) fn pending_hash(hash: &FeedHash) -> FeedHash {
    let mut pending = hash.clone();
    pending.hash.clear();
    pending
}

async fn fill_batch<T>(rx: &mut tokio::sync::mpsc::Receiver<T>, size: usize) -> Vec<T> {
    let mut batch = Vec::with_capacity(size);
    loop {
        let limit = size - batch.len();
        if limit == 0 || rx.recv_many(&mut batch, limit).await == 0 {
            return batch;
        }
    }
}

async fn synchronize_json<F, T, PS>(ps: &PS, hash: &FeedHash, f: F) -> Result<(), WorkerError>
where
    F: Fn(std::sync::mpsc::Sender<T>) -> Result<(), WorkerError> + Send + 'static,
    T: Plugin + Send + Sync + 'static,
    PS: PluginStorer + Send + Sync + 'static,
{
    const BATCH_SIZE: usize = 5000;

    let (tx_async, mut rx_async) = tokio::sync::mpsc::channel::<T>(BATCH_SIZE);

    let (tx_blocking, rx_blocking) = std::sync::mpsc::channel::<T>();

    // background task to bridge between sync and async.
    // If we don't do that we may block the runtime
    let forwarder = tokio::spawn(async move {
        for item in rx_blocking {
            if tx_async.send(item).await.is_err() {
                break;
            }
        }
    });

    let serde_handler = tokio::task::spawn_blocking(move || f(tx_blocking));

    loop {
        let batch = fill_batch(&mut rx_async, BATCH_SIZE).await;
        if batch.is_empty() {
            break;
        }
        ps.store_plugins(hash, batch).await?;
    }

    serde_handler
        .await
        .expect("tokio::task::spawn_blocking to be executed to run")?;
    forwarder
        .await
        .expect("tokio::task::spawn_blocking to be executed to run");

    Ok(())
}

pub async fn synchronize_feed<T>(
    ps: &T,
    feed_hash: FeedHash,
    signature_check: bool,
) -> Result<(), WorkerError>
where
    T: PluginStorer + Send + Sync + 'static,
{
    match feed_hash.typus {
        FeedType::Products => tracing::debug!(?feed_hash.typus, "Not supported, ignoring."),
        FeedType::Advisories => {
            let path = feed_hash.path.clone();
            let hash = feed_hash.hash.clone();
            ps.prepare_feed(&feed_hash).await?;
            synchronize_advisories(ps, path, hash, signature_check).await?;
            ps.store_hash(&feed_hash).await?;
        }
        FeedType::NASL => {
            let path = feed_hash.path.clone();
            let hash = feed_hash.hash.clone();
            ps.prepare_feed(&feed_hash).await?;
            synchronize_plugins(ps, path, hash, signature_check).await?;
            ps.store_hash(&feed_hash).await?;
        }
    };
    Ok(())
}

async fn synchronize_advisories<T>(
    ps: &T,
    path: PathBuf,
    new_hash: String,
    signature_check: bool,
) -> Result<(), WorkerError>
where
    T: PluginStorer + Send + Sync + 'static,
{
    let hash = FeedHash {
        hash: new_hash,
        path: path.clone(),
        typus: FeedType::Advisories,
    };

    synchronize_json::<_, VulnerabilityData, _>(ps, &hash, move |sender| {
        let loader = Loader::from_feed_path(&path);
        let advisories_files = advisory_loader(signature_check, &loader)
            .map_err(|e| WorkerError::Sync(Box::new(e)))?;
        for result in advisories_files {
            match result {
                Ok(x) => {
                    for adv in x.advisories.advisories {
                        let data = VulnerabilityData {
                            adv,
                            family: x.advisories.family.clone(),
                            filename: x.filename.to_string_lossy().into_owned(),
                        };

                        if sender.send(data).is_err() {
                            break;
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "Unable to load advisories_file. Skipping.")
                }
            };
        }
        Ok(())
    })
    .await
}

async fn synchronize_plugins<T>(
    ps: &T,
    mut path: PathBuf,
    new_hash: String,
    signature_check: bool,
) -> Result<(), WorkerError>
where
    T: PluginStorer + Send + Sync + 'static,
{
    let not_found = || {
        WorkerError::Sync(Box::new(std::io::Error::other(
            "vt-metadata.json not found",
        )))
    };
    // if a feedpath is provided we expect a vt-metadata.json
    // if it is not a dir we assume it is the json file and continue
    let dir_path = path.clone();
    let mut sumsfile = HashMap::new();
    let loader = Loader::from_feed_path(&dir_path);
    if path.is_dir() {
        if signature_check {
            // perform the signature check, and verify the vt-metadata json file
            check_signature(&dir_path)?;
            let mut hashsumloader = HashSumNameLoader::sha256(&loader)?;
            while let Some(Ok(item)) = hashsumloader.next() {
                sumsfile.insert(item.file_name.clone(), item);
            }

            if let Some(jsonfile) = sumsfile.get(Path::new("vt-metadata.json")) {
                jsonfile.verify()?;
            }
        };

        path.push("vt-metadata.json");
        if !path.is_file() {
            return Err(not_found());
        }
    }

    let hash = FeedHash {
        hash: new_hash,
        path: path.clone(),
        typus: FeedType::NASL,
    };

    synchronize_json(ps, &hash, move |sender| {
        // Load the hash256 sums and file names from the hash256sums file,
        // which was already verified (signature check)
        let mut sumsfile = HashMap::new();
        let loader = Loader::from_feed_path(&dir_path);

        if signature_check {
            check_signature(&dir_path)?;
            let mut hashsumloader = HashSumNameLoader::sha256(&loader)?;
            while let Some(Ok(item)) = hashsumloader.next() {
                sumsfile.insert(item.file_name.clone(), item);
            }
        }
        // inc files in the feed, are not listed in the vt-metadata json.
        // Therefore, we create a list of inc files and perform the integrity
        // check iterating on this list.
        // TODO: improve the signature check for the whole feed.
        let target_ext = OsStr::new("inc");
        let inc_files = WalkDir::new(&dir_path)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_file())
            .map(|entry| entry.into_path())
            .filter(|path| path.extension() == Some(target_ext))
            .collect::<Vec<_>>();
        for element in inc_files.iter() {
            let element_aux = element
                .strip_prefix(&dir_path)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let inc_f = VTData {
                oid: element_aux.clone(),
                filename: element_aux,
                ..Default::default()
            };

            if let Err(e) = verify_signature_and_send(&sender, &sumsfile, inc_f, signature_check) {
                if e.is::<std::sync::mpsc::SendError<VTDataMessage>>() {
                    // The channel is closed, we are in a shutdown
                    return Ok(());
                }
                tracing::warn!("failed to verify vt signature: {e}");
            }
        }

        // for nasl files we do the same, but iteration is done over json objects in
        // the vt-metadata.json
        let file = std::fs::File::open(&path).map_err(|_| not_found())?;
        let reader = BufReader::new(file);
        for element in json_stream::iter_json_array::<VTData, _>(reader).filter_map(|x| x.ok()) {
            if let Err(e) = verify_signature_and_send(&sender, &sumsfile, element, signature_check)
            {
                if e.is::<std::sync::mpsc::SendError<VTDataMessage>>() {
                    // The channel is closed, we are in a shutdown
                    return Ok(());
                }
                tracing::warn!("failed to verify nasl signature: {e}");
            }
        }

        Ok(())
    })
    .await
}

// Sends a VTdatamessage struct to be loaded
fn verify_signature_and_send(
    sender: &std::sync::mpsc::Sender<VTDataMessage>,
    sumsfile: &HashMap<PathBuf, HashSumFileItem<'_>>,
    item: VTData,
    signature_check: bool,
) -> anyhow::Result<()> {
    let hashsum = if signature_check {
        let Some(checker) = sumsfile.get(Path::new(&item.filename)) else {
            return Err(anyhow::anyhow!(
                "File not present in sumsfile: {:?}",
                item.filename
            ));
        };
        checker
            .verify()
            .map_err(|e| anyhow::anyhow!("Wrong hashsum for file: {e:?}"))?;
        checker.get_hashsum()
    } else {
        "".into()
    };
    sender
        .send(VTDataMessage { item, hashsum })
        .map_err(|e| e.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
struct VTDataMessage {
    #[serde(flatten)]
    item: VTData,
    hashsum: String,
}

impl Plugin for VTDataMessage {
    fn oid(&self) -> &str {
        self.item.oid()
    }

    fn into_advisory(self) -> Option<VulnerabilityData> {
        self.item.into_advisory()
    }

    fn vulnerability_test(&self) -> Option<&VTData> {
        Some(&self.item)
    }

    fn hashsum(&self) -> &str {
        &self.hashsum
    }
}
