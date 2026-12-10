use std::{collections::HashMap, sync::Arc, time::Duration};

use container_image_scanner::{
    ExternalError,
    config::Config,
    image,
    image::{Credential, Image, ImageID},
};
use futures::StreamExt;
use tokio::{
    sync::{Mutex, RwLock},
    task::{Id, JoinSet},
    time,
};
use tracing::{debug, instrument, warn};

use crate::{
    container_image_scanner::{
        self,
        image::{DockerV2Registry, ImageParseError, ImageState},
        messages::CustomerMessage,
        scheduling::{
            db::{DataBase, images::DBImages, preferences::DBPreferences, scan::DBScan},
            scanner::{ScannerArchImageError, ScannerError},
        },
    },
    crypt::Crypter,
    database::dao::{DAOError, Execute, Fetch, RetryExec, StreamFetch},
};
use scannerlib::{
    models,
    notus::{Notus, NotusError},
};

// TODO: refactor, this got a bit too messy
pub mod db;
mod scanner;

pub async fn image_failed(pool: &DataBase, id: &ImageID) {
    if let Err(error) = DBImages::new(pool, (id, ImageState::Failed))
        .retry_exec()
        .await
    {
        tracing::warn!(%error, "Unable to set status to failed.")
    }
}

pub async fn image_success(pool: &DataBase, id: &ImageID) {
    if let Err(error) = DBImages::new(pool, (id, ImageState::Succeeded))
        .retry_exec()
        .await
    {
        tracing::warn!(%error, "Unable to set status to succeeded.")
    }
}

#[derive(Debug, Clone)]
pub struct ProcessingImage {
    pub id: String,
    pub image: Vec<Result<Image, ImageParseError>>,
    pub credentials: Option<Credential>,
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("Unable to parse image: {0}")]
    Parse(#[from] ImageParseError),
    #[error("{0}")]
    Registry(#[from] RegistryError),
}

#[derive(Debug, Default)]
pub struct DiscoveredImages {
    pub images: Vec<Image>,
    pub errors: Vec<DiscoveryError>,
}

/// Scheduler is responsible to start, stop and storing results of scans.
///
/// It retrieves commands usually by the endpoint handler to either start or stop a scan.
/// It then sets the status of that scan to queued and regularly verifies if a scan can be started
/// when the scan is finished it also sets the status to either succeed or failed.
pub struct Scheduler {
    pool: DataBase,
    config: Arc<Config>,
    crypter: Arc<Crypter>,
    products: Arc<RwLock<Notus>>,
}

impl Scheduler {
    fn new(
        config: Arc<Config>,
        crypter: Arc<Crypter>,
        pool: DataBase,
        products: Arc<RwLock<Notus>>,
    ) -> Self {
        Scheduler {
            pool,
            config,
            crypter,
            products,
        }
    }

    pub fn init(
        config: Arc<Config>,
        crypter: Arc<Crypter>,
        pool: DataBase,
        products: Arc<RwLock<Notus>>,
    ) -> Scheduler {
        Self::new(config, crypter, pool, products)
    }
}

//TODO delete
struct InitializedRegistry<'a> {
    id: &'a ImageID,
    registry: DockerV2Registry,
}

use crate::container_image_scanner::image::RegistryError;

impl Scheduler {
    #[cfg(test)]
    pub fn pool(&self) -> DataBase {
        self.pool.clone()
    }

    #[cfg(test)]
    pub fn config(&self) -> Arc<Config> {
        self.config.clone()
    }

    #[cfg(test)]
    pub fn products(&self) -> Arc<RwLock<Notus>> {
        self.products.clone()
    }

    async fn registry(
        pool: &DataBase,
        id: &str,
        credentials: Option<Credential>,
    ) -> Result<DockerV2Registry, RegistryError> {
        let result = DBPreferences::new(pool, id.to_owned())
            .stream_fetch()
            .filter_map(|x| async move { x.ok() });
        let prefs = image::RegistryPreference::parse_preferences(result).await;
        DockerV2Registry::initialize(credentials, prefs)
    }

    #[instrument(skip_all, fields(id = pimage.id))]
    async fn resolve_all_images(
        pool: DataBase,
        pimage: &ProcessingImage,
    ) -> Result<DiscoveredImages, ExternalError> {
        let registry = Self::registry(&pool, &pimage.id, pimage.credentials.clone()).await?;
        let mut discovered = DiscoveredImages::default();
        for image in &pimage.image {
            let image = match image {
                Ok(image) => image.clone(),
                Err(error) => {
                    discovered.errors.push(DiscoveryError::Parse(error.clone()));
                    continue;
                }
            };
            for resolved in registry.resolve_image(image).await {
                match resolved {
                    Ok(image) => discovered.images.push(image),
                    Err(error) => discovered.errors.push(DiscoveryError::Registry(error)),
                }
            }
        }
        tracing::debug!(
            id = pimage.id,
            images = discovered.images.len(),
            errors = discovered.errors.len(),
            "Resolved"
        );
        Ok(discovered)
    }

    #[instrument(skip_all, fields(id=image.id))]
    pub(crate) async fn resolve_and_store_images(
        pool: DataBase,
        image: ProcessingImage,
    ) -> Result<(), DAOError> {
        let id = &image.id as &str;
        DBScan::new(&pool, (id, models::Phase::Running))
            .retry_exec()
            .await?;
        tracing::debug!("Set to running.");
        let discovered = match Self::resolve_all_images(pool.clone(), &image).await {
            Err(e) => {
                warn!(error=%e, ids=?image.id, "Unable to initialize registry. Setting scan to failed.");
                return DBScan::new(&pool, (id, models::Phase::Failed))
                    .retry_exec()
                    .await;
            }
            Ok(x) => x,
        };
        for error in &discovered.errors {
            let registry = match error {
                DiscoveryError::Parse(_) => None,
                DiscoveryError::Registry(error) => error.registry.clone(),
            };
            CustomerMessage::error(registry, error.to_string(), None)
                .store(&pool, id)
                .await;
        }
        DBScan::new(&pool, (id, &discovered)).retry_exec().await
    }

    pub(crate) async fn start_scans(
        config: Arc<Config>,
        crypter: Arc<Crypter>,
        conn: Arc<Mutex<DataBase>>,
        products: Arc<RwLock<Notus>>,
    ) {
        tracing::trace!("checking for requested and scanning");
        // Keeps fetching and resolving the images exclusive,
        // only one scheduling tick at a time can request new scans.
        let guard = conn.lock().await;
        let pool = guard.clone();

        let requested = match DBImages::new(&pool, (crypter.as_ref(), config.max_scans))
            .fetch()
            .await
        {
            Ok(r) => r,
            Err(error) => {
                tracing::warn!(%error, "Unable to fetch images from the DB");
                return;
            }
        };
        let catalog_pool = pool.clone();
        for r in requested {
            if let Err(error) = Self::resolve_and_store_images(catalog_pool.clone(), r).await {
                tracing::warn!(%error, "Unable to set image status after fetching the images");
            }
        }

        let scan_pool = pool.clone();
        let (mut running_scans, image_ids) =
            Self::scan_images(config, crypter, scan_pool, products).await;
        drop(guard);

        // wait for all jobs to be completed
        // join_next instead of join_all prevents one panic from canceling all others and
        // spreading upstream
        while let Some(res) = running_scans.join_next().await {
            if let Err(error) = res {
                match image_ids.get(&error.id()) {
                    Some(id) => {
                        tracing::warn!(%error, scan_id = id.id(), image = id.image(), "Image scan aborted unexpectedly");
                        image_failed(&pool, id).await;
                    }
                    None => tracing::warn!(%error, "Image scan aborted unexpectedly; unknown task"),
                }
            }
        }

        // This is atomic and doesn't need to be in the lock
        if let Err(error) = DBScan::new(&pool, models::Phase::Succeeded).exec().await {
            tracing::warn!(%error, "Unable to set scans to finished");
        }
    }

    #[instrument(skip_all, fields(id=id.id(), image=id.image()))]
    async fn scan_image(
        config: Arc<Config>,
        pool: DataBase,
        products: Arc<RwLock<Notus>>,
        id: &ImageID,
        credentials: Option<Credential>,
    ) {
        match Self::registry(&pool, id.id(), credentials).await {
            Ok(registry) => {
                let registry = InitializedRegistry { id, registry };

                match scanner::scan_image(config.clone(), pool.clone(), products, &registry).await {
                    Ok(_) => {
                        image_success(&pool, id).await;
                    }
                    Err(err) => {
                        if err.iter().any(ScannerError::consider_failure_reason) {
                            image_failed(&pool, id).await;
                        } else {
                            image_success(&pool, id).await;
                        }
                        for e in err {
                            if let ScannerError::Image(ScannerArchImageError::Notus(
                                NotusError::UnknownProduct(product),
                            )) = &e
                            {
                                tracing::info!(product, "Not found in notus products.");
                            } else {
                                tracing::error!(error=%e, "Scan failed due to error.");
                            }
                            CustomerMessage::error(Some(id.image.clone()), format!("{e}"), None)
                                .store(&pool, id.id())
                                .await;
                        }
                    }
                }
                // Contains http client with inner buffers so we don't want to it to potentially
                // linger around
                drop(registry);
            }

            Err(error) => tracing::warn!(%error, "Unable to initiate registry"),
        }
    }

    async fn scan_images(
        config: Arc<Config>,
        crypter: Arc<Crypter>,
        pool: DataBase,
        products: Arc<RwLock<Notus>>,
    ) -> (JoinSet<()>, HashMap<Id, ImageID>) {
        let mut js = JoinSet::new();
        let mut ids = HashMap::new();

        let scans = match DBImages::new(
            &pool,
            (
                crypter.as_ref(),
                config.image_max_scanning(),
                config.image_batch_size(),
            ),
        )
        .exec()
        .await
        {
            Ok(x) => x,
            Err(error) => {
                tracing::warn!(%error, "Unable to set images to running.");
                return (js, ids);
            }
        };

        for (id, credentials) in scans {
            let pool = pool.clone();
            let config = config.clone();
            let products = products.clone();
            let image_id = id.clone();
            let handle = js.spawn(async move {
                Self::scan_image(config, pool.clone(), products, &image_id, credentials).await;
            });
            ids.insert(handle.id(), id);
        }
        (js, ids)
    }

    pub async fn run(self) {
        // we use the batch_size as the check_interval this allows customers to express:
        // 10:2 for a 1000mb/s
        // 25:2 for a 2500mb/s
        // 50:2 for a 5000mb/s
        // 100:2 for a 10000mb/s
        // and so on.
        let check_interval = Duration::from_secs(if self.config.image.batch_size == 0 {
            1
        } else {
            self.config.image.batch_size as u64
        });
        let mut interval = time::interval(check_interval);
        let config = self.config.clone();

        let pool = self.pool.clone();
        // ehww....
        let conn = pool.clone();
        let conn = Arc::new(Mutex::new(conn));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let products = self.products.clone();
                    let config = config.clone();
                    let conn = conn.clone();
                    tokio::spawn(Self::start_scans(config, self.crypter.clone(), conn, products));
                }
                else => {
                    debug!("Channel closed, good bye");
                    break;
                }
            }
        }
    }
}
