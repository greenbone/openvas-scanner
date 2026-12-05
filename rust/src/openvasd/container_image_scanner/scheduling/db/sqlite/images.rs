use std::{collections::HashMap, str::FromStr};

use futures::StreamExt;
use sqlx::{Row, sqlite::SqliteRow};

use crate::{
    container_image_scanner::{
        image::{Credential, Image, ImageID, ImageParseError, ImageState},
        scheduling::ProcessingImage,
    },
    crypt::Crypt,
    database::dao::{DAOError, DAOPromiseRef, Execute, Fetch},
};

pub type DBImages<'o, T> = super::DB<'o, T>;

impl From<SqliteRow> for ImageID {
    fn from(row: SqliteRow) -> Self {
        let id: i64 = row.get("id");
        Self {
            id: id.to_string(),
            image: row.get("image"),
        }
    }
}

impl<'o> Fetch<Option<ImageState>> for DBImages<'o, (&'o str, &'o Image)> {
    fn fetch<'a, 'b>(&'a self) -> DAOPromiseRef<'b, Option<ImageState>>
    where
        'a: 'b,
    {
        Box::pin(async move {
            let (id, image) = &self.input;
            let hdf = sqlx::query_scalar::<_, String>(
                "SELECT status FROM images WHERE id = ? AND image = ?",
            )
            .bind(id)
            .bind(image.to_string())
            .fetch_optional(self.pool)
            .await;
            match hdf {
                Ok(x) => Ok(x.map(|x| ImageState::from_str(&x).unwrap())),
                Err(err) => Err(DAOError::from(err)),
            }
        })
    }
}
impl<'o> Execute<()> for DBImages<'o, (&'o ImageID, ImageState)> {
    fn exec<'a, 'b>(&'a self) -> DAOPromiseRef<'b, ()>
    where
        'a: 'b,
    {
        Box::pin(async move {
            let (ids, status) = &self.input;
            sqlx::query(
                r#"
            UPDATE images
            SET status = ?
            WHERE id = ? AND image = ?"#,
            )
            .bind(status.as_ref())
            .bind(ids.id())
            .bind(ids.image())
            .execute(self.pool)
            .await
            .map_err(DAOError::from)
            .map(|_| ())
        })
    }
}

impl<'o, C> Execute<Vec<(ImageID, Option<Credential>)>> for DBImages<'o, (&'o C, usize, usize)>
where
    C: Sync + Crypt,
{
    fn exec<'a, 'b>(&'a self) -> DAOPromiseRef<'b, Vec<(ImageID, Option<Credential>)>>
    where
        'a: 'b,
    {
        Box::pin(async move {
            let (crypter, max_scanning, batch_size) = self.input;

            let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
            let scan_limit = match max_scanning {
                0 => -1,
                max => {
                    let max = max as i64;
                    let current_scanning: (i64,) =
                        sqlx::query_as("SELECT COUNT(*) FROM images WHERE status = 'scanning'")
                            .fetch_one(&mut *tx)
                            .await?;
                    if current_scanning.0 >= max {
                        0
                    } else {
                        max - current_scanning.0
                    }
                }
            };
            if scan_limit == 0 {
                return Ok(vec![]);
            }
            let limit = match batch_size {
                0 => scan_limit,
                max if max > scan_limit as usize => scan_limit,
                max => max as i64,
            };

            let rows = sqlx::query(
                r#"
    SELECT i.id, i.image, s.auth_data
    FROM images i
    JOIN scans s ON s.id = i.id
    WHERE i.status = 'pending'
    ORDER BY s.host_finished ASC, s.id ASC, i.image ASC
    LIMIT ?
    "#,
            )
            .bind(limit)
            .fetch_all(&mut *tx)
            .await?;
            let mut result = Vec::with_capacity(rows.len());
            for row in rows {
                // TODO: The API and DB supports multiple credentials but the actual scanning
                // currently doesn't.
                // For now we use first configured credential only.
                let credentials = match Credential::from_sqlrow(&row, crypter).await {
                    Ok(credentials) => credentials.first().cloned(),
                    Err(e) => {
                        tracing::warn!("Failed to get credentials, continuing without: {e}");
                        None
                    }
                };
                let id: ImageID = row.into();

                sqlx::query(
                    r#"
        UPDATE images
        SET status = 'scanning'
        WHERE id = ? AND image = ?
        "#,
                )
                .bind(id.id())
                .bind(id.image())
                .execute(&mut *tx)
                .await?;
                result.push((id, credentials));
            }
            tx.commit().await?;

            Ok(result)
        })
    }
}
impl<'o, C> Fetch<Vec<ProcessingImage>> for DBImages<'o, (&'o C, usize)>
where
    C: Sync + Crypt,
{
    fn fetch<'a, 'b>(&'a self) -> DAOPromiseRef<'b, Vec<ProcessingImage>>
    where
        'a: 'b,
    {
        Box::pin(async move {
            let (crypter, limit) = self.input;
            let mut stream = sqlx::query(
                r#"
        WITH running_count AS (
            SELECT COUNT(*) AS running_total
            FROM scans
            WHERE status = 'running'
        ),
        selected_scans AS (
            SELECT id, auth_data
            FROM scans
            WHERE status = 'requested'
            ORDER BY created_at ASC
            LIMIT (
                SELECT CASE
                    WHEN running_total < ? or ? = 0 THEN 1
                    ELSE 0
                END
                FROM running_count
            )
        )
        SELECT 
            r.id,
            r.host AS registry,
            s.auth_data
        FROM registry r
        JOIN selected_scans s
          ON r.id = s.id"#,
            )
            .bind(limit as i64)
            .bind(limit as i64)
            .fetch(self.pool);
            type ImageResult = Result<Image, ImageParseError>;

            let mut map: HashMap<i64, (Vec<ImageResult>, Option<Credential>)> = HashMap::new();

            while let Some(row_result) = stream.next().await {
                let row = match row_result {
                    Ok(x) => x,
                    Err(e) => {
                        unreachable!(
                            "Unreachable: SQL query failed despite static structure. Error: {}",
                            e
                        )
                    }
                };

                let registry: String = row.get("registry");
                let image = registry.parse();

                let id: i64 = row.get("id");

                // TODO: The API and DB supports multiple credentials but the actual scanning
                // currently doesn't.
                // For now we use first configured credential only.
                let credential = match Credential::from_sqlrow(&row, crypter).await {
                    Ok(credentials) => credentials.first().cloned(),
                    Err(e) => {
                        tracing::warn!("Failed to get credentials, continuing without: {e}");
                        None
                    }
                };

                let entry = map.entry(id).or_insert_with(|| (Vec::new(), credential));

                entry.0.push(image);
            }

            map.into_iter()
                .map(|(id, (image, credentials))| {
                    Ok(ProcessingImage {
                        id: id.to_string(),
                        image,
                        credentials,
                    })
                })
                .collect()
        })
    }
}

#[cfg(test)]
mod test {
    use std::{
        str::FromStr,
        sync::atomic::{AtomicU64, Ordering},
    };

    use scannerlib::models;

    use crate::{
        container_image_scanner::{
            image::{Image, ImageState},
            scans_utils::Fakes,
            scheduling::{
                DiscoveredImages,
                db::{images::DBImages, scan::DBScan},
            },
        },
        database::dao::Execute,
    };

    static IMAGE_COUNTER: AtomicU64 = AtomicU64::new(0);
    static SCAN_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn image_url() -> String {
        format!(
            "oci://myregistry/myscan{}:my_tag{}",
            SCAN_COUNTER.load(Ordering::Relaxed),
            IMAGE_COUNTER.fetch_add(1, Ordering::Relaxed),
        )
    }

    fn generate_scan(image_amount: u64) -> models::Scan {
        models::Scan {
            scan_id: SCAN_COUNTER.fetch_add(1, Ordering::Relaxed).to_string(),
            target: models::Target {
                hosts: (0..image_amount).map(|_| image_url()).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn select_next_images_based_on_the_scan_with_the_least_amount_of_host_finished() {
        let mut fakes = Fakes::init().await;
        let scans = [generate_scan(10), generate_scan(3), generate_scan(5)];
        let mut ids = Vec::with_capacity(scans.len());
        let pool = fakes.pool();
        for s in scans {
            let images = s
                .target
                .hosts
                .iter()
                .map(|x| Image::from_str(x).unwrap())
                .collect();
            let scan_id = fakes.simulate_start_scan("me", s).await.0;
            let scan_id = fakes.internal_id("me", &scan_id).await;
            // insert all the images and set the corresponding status values for scan
            let discovered = DiscoveredImages {
                images,
                errors: Vec::new(),
            };
            DBScan::new(&pool, (&scan_id as &str, &discovered))
                .exec()
                .await
                .unwrap();
            ids.push(scan_id);
        }
        let validate = async |rounds, ids| {
            for _ in 0..rounds {
                for id in &ids {
                    let mut requested =
                        DBImages::new(&pool, (fakes.entry.db.crypter().as_ref(), 0, 1))
                            .exec()
                            .await
                            .unwrap();
                    assert_eq!(requested.len(), 1);
                    let rid = requested.pop().unwrap().0;
                    assert_eq!(id, &rid.id);
                    // mark as failed to trigger host_finished trigger
                    DBImages::new(&pool, (&rid, ImageState::Failed))
                        .exec()
                        .await
                        .unwrap();
                }
            }
        };

        validate(3, ids.clone()).await;
        ids.remove(1);
        validate(2, ids.clone()).await;
        ids.remove(1);
        validate(5, ids.clone()).await;
    }
}
