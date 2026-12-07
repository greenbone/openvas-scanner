use std::{sync::Arc, time::Duration};

use container_image_scanner::{
    ExternalError,
    config::Config,
    image,
    image::{Credential, Image, ImageID},
};
use tokio::{sync::RwLock, task::JoinSet, time};
use tracing::{debug, instrument, warn};

use crate::{
    container_image_scanner::{
        self,
        image::{DockerV2Registry, ImageParseError, ImageState},
        messages::CustomerMessage,
        scheduling::scanner::{ScannerArchImageError, ScannerError},
    },
    database::sqlite::SqliteDatabase,
};
use scannerlib::notus::{Notus, NotusError};

mod scanner;

async fn set_image_state(db: &SqliteDatabase, id: &ImageID, state: ImageState) {
    let result = match db.conn().await {
        Ok(mut conn) => conn.cis_set_image_state(id, state).await,
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        tracing::warn!(%error, state = state.as_ref(), "Unable to set image status.")
    }
}

pub async fn image_failed(db: &SqliteDatabase, id: &ImageID) {
    set_image_state(db, id, ImageState::Failed).await
}

pub async fn image_success(db: &SqliteDatabase, id: &ImageID) {
    set_image_state(db, id, ImageState::Succeeded).await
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
    db: Arc<SqliteDatabase>,
    config: Arc<Config>,
    products: Arc<RwLock<Notus>>,
}

impl Scheduler {
    fn new(config: Arc<Config>, db: Arc<SqliteDatabase>, products: Arc<RwLock<Notus>>) -> Self {
        Scheduler {
            db,
            config,
            products,
        }
    }

    pub fn init(
        config: Arc<Config>,
        db: Arc<SqliteDatabase>,
        products: Arc<RwLock<Notus>>,
    ) -> Scheduler {
        Self::new(config, db, products)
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
    pub fn db(&self) -> Arc<SqliteDatabase> {
        self.db.clone()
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
        db: &SqliteDatabase,
        id: &str,
        credentials: Option<Credential>,
    ) -> Result<DockerV2Registry, RegistryError> {
        let keys = image::RegistryPreference::ALL.map(|x| x.key());
        let preferences = match id.parse::<i64>() {
            Ok(oid) => db
                .get_preferences(oid, &keys)
                .await
                .unwrap_or_else(|error| {
                    warn!(%error, id, "Unable to fetch preferences, continuing without.");
                    Vec::new()
                }),
            Err(error) => {
                warn!(%error, id, "Invalid scan id, continuing without preferences.");
                Vec::new()
            }
        };
        let prefs =
            image::RegistryPreference::parse_preferences(futures::stream::iter(preferences)).await;
        DockerV2Registry::initialize(credentials, prefs)
    }

    #[instrument(skip_all, fields(id = pimage.id))]
    async fn resolve_all_images(
        db: &SqliteDatabase,
        pimage: &ProcessingImage,
    ) -> Result<DiscoveredImages, ExternalError> {
        let registry = Self::registry(db, &pimage.id, pimage.credentials.clone()).await?;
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
        db: &SqliteDatabase,
        image: ProcessingImage,
    ) -> anyhow::Result<()> {
        let id = &image.id as &str;
        let oid: i64 = id.parse()?;
        // The scan is already running. No session is held
        // while the registry is queried.
        let discovered = match Self::resolve_all_images(db, &image).await {
            Err(e) => {
                warn!(error=%e, ids=?image.id, "Unable to initialize registry. Setting scan to failed.");
                return db.conn().await?.cis_fail_scan(oid).await;
            }
            Ok(x) => x,
        };
        for error in &discovered.errors {
            let registry = match error {
                DiscoveryError::Parse(_) => None,
                DiscoveryError::Registry(error) => error.registry.clone(),
            };
            CustomerMessage::error(registry, error.to_string(), None)
                .store(db, id)
                .await;
        }
        let mut tx = db.tx().await?;
        tx.cis_set_scan_images(oid, &discovered).await?;
        tx.commit().await
    }

    pub(crate) async fn start_scans(
        config: Arc<Config>,
        db: Arc<SqliteDatabase>,
        products: Arc<RwLock<Notus>>,
    ) {
        tracing::trace!("checking for requested and scanning");
        // Ticks may overlap: starting a scan and claiming images are single atomic statements
        // that enforce max_scans and the image limits in the database, so no lock is needed.
        let requested = match db.conn().await {
            Ok(mut conn) => conn.cis_start_requested_scan(config.max_scans).await,
            Err(error) => Err(error),
        };
        match requested {
            Ok(Some(r)) => {
                if let Err(error) = Self::resolve_and_store_images(&db, r).await {
                    tracing::warn!(%error, "Unable to set image status after fetching the images");
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "Unable to fetch images from the DB");
                return;
            }
        }

        let running_scans = Self::scan_images(config, db.clone(), products).await;

        // wait for all jobs to be completed
        running_scans.join_all().await;

        let finished = match db.conn().await {
            Ok(mut conn) => conn.cis_finish_scans().await,
            Err(error) => Err(error),
        };
        if let Err(error) = finished {
            tracing::warn!(%error, "Unable to set scans to finished");
        }
    }

    #[instrument(skip_all, fields(id=id.id(), image=id.image()))]
    async fn scan_image(
        config: Arc<Config>,
        db: &SqliteDatabase,
        products: Arc<RwLock<Notus>>,
        id: &ImageID,
        credentials: Option<Credential>,
    ) {
        match Self::registry(db, id.id(), credentials).await {
            Ok(registry) => {
                let registry = InitializedRegistry { id, registry };

                match scanner::scan_image(config.clone(), db, products, &registry).await {
                    Ok(_) => {
                        image_success(db, id).await;
                    }
                    Err(err) => {
                        if err.iter().any(ScannerError::consider_failure_reason) {
                            image_failed(db, id).await;
                        } else {
                            image_success(db, id).await;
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
                                .store(db, id.id())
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
        db: Arc<SqliteDatabase>,
        products: Arc<RwLock<Notus>>,
    ) -> JoinSet<()> {
        let mut js = JoinSet::new();

        let claimed = match db.conn().await {
            Ok(mut conn) => {
                conn.cis_claim_images(config.image_max_scanning(), config.image_batch_size())
                    .await
            }
            Err(error) => Err(error),
        };
        let scans = match claimed {
            Ok(x) => x,
            Err(error) => {
                tracing::warn!(%error, "Unable to set images to running.");
                return js;
            }
        };

        for (id, credentials) in scans {
            let db = db.clone();
            let config = config.clone();
            let products = products.clone();
            js.spawn(async move {
                Self::scan_image(config, &db, products, &id, credentials).await;
            });
        }
        js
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

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let products = self.products.clone();
                    let config = config.clone();
                    tokio::spawn(Self::start_scans(config, self.db.clone(), products));
                }
                else => {
                    debug!("Channel closed, good bye");
                    break;
                }
            }
        }
    }
}
