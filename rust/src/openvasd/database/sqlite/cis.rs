// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use super::insert_values_chunked;
use crate::{
    container_image_scanner::{
        DiscoveredImages, ProcessingImage,
        image::{Credential, Image, ImageID, ImageState},
    },
    database::sqlite::scans::ScanIdentifier,
};
use scannerlib::models;
use sqlx::{Row, SqliteConnection};
use std::{collections::HashMap, ops::DerefMut, str::FromStr};

impl super::SqliteDatabase {
    pub async fn get_preferences(
        &self,
        oid: i64,
        keys: &[&str],
    ) -> anyhow::Result<Vec<(String, String)>> {
        let res = sqlx::query_as("SELECT key, value FROM preferences WHERE id = ? AND key IN (SELECT value FROM json_each(?))")
            .bind(oid)
            .bind(serde_json::to_string(&keys)?)
            .fetch_all(&self.pool)
            .await?;
        Ok(res)
    }
}

impl<'a, C> super::Session<'a, C>
where
    C: DerefMut<Target = SqliteConnection> + Send,
{
    pub async fn insert_cis_scan(
        &mut self,
        client_id: &str,
        scan: &models::Scan,
    ) -> anyhow::Result<i64> {
        let scan_oid = self.insert_generic_scan(client_id, scan).await?;

        insert_values_chunked(
            &mut *self.conn,
            "INSERT INTO registry (id, host)",
            |mut b, registry| {
                b.push_bind(scan_oid).push_bind(registry);
            },
            &scan.target.hosts,
            2,
        )
        .await?;

        let excluded_images = scan
            .target
            .excluded_hosts
            .iter()
            .map(|image| {
                Image::from_str(image)
                    .map(|image| image.to_string())
                    .unwrap_or_else(|_| image.clone())
            })
            .collect::<Vec<_>>();

        insert_values_chunked(
            &mut *self.conn,
            "INSERT OR IGNORE INTO images (id, image, status)",
            |mut b, img| {
                b.push_bind(scan_oid)
                    .push_bind(img)
                    .push_bind(ImageState::Excluded.as_ref());
            },
            &excluded_images,
            3,
        )
        .await?;

        Ok(scan_oid)
    }

    pub async fn get_cis_scan(&mut self, id: ScanIdentifier) -> anyhow::Result<models::Scan> {
        let oid = self.id_to_oid(id).await?;

        let hosts: Vec<String> = sqlx::query_scalar("SELECT host FROM registry WHERE id = ?")
            .bind(oid)
            .fetch_all(&mut *self.conn)
            .await?;

        let preferences: Vec<models::ScanPreference> =
            sqlx::query_as("SELECT key, value FROM preferences WHERE id = ?")
                .bind(oid)
                .fetch_all(&mut *self.conn)
                .await?;

        let (scan_id, auth_data): (String, String) =
            sqlx::query_as("SELECT scan_id, auth_data FROM scans WHERE id = ?")
                .bind(oid)
                .fetch_one(&mut *self.conn)
                .await?;

        // TODO: filter and verify in insert
        let credentials: Vec<models::Credential> = self.decrypt(&auth_data).await?;

        Ok(models::Scan {
            scan_id,
            target: models::Target {
                hosts,
                credentials,
                ..Default::default()
            },
            scan_preferences: preferences,
            ..Default::default()
        })
    }

    /// Returns the status of a container image scan.
    ///
    /// Unlike the scanner's `scan_get_status` this does not read `host_scanning`, which does
    /// not exist in the container image scanner database, and uses the `host_finished` counter
    /// maintained by the image triggers instead of deriving it.
    pub async fn cis_scan_get_status(&mut self, oid: i64) -> anyhow::Result<models::Status> {
        let row = sqlx::query(
            r#"
            SELECT start_time, end_time, status,
                   host_all, host_alive, host_dead, host_queued, host_finished, host_excluded
            FROM scans
            WHERE id = ?
            "#,
        )
        .bind(oid)
        .fetch_one(&mut *self.conn)
        .await?;

        Ok(models::Status {
            start_time: row.get::<Option<u64>, _>("start_time"),
            end_time: row.get::<Option<u64>, _>("end_time"),
            status: row.get::<String, _>("status").parse()?,
            host_info: Some(models::HostInfo {
                all: row.get("host_all"),
                alive: row.get("host_alive"),
                dead: row.get("host_dead"),
                queued: row.get("host_queued"),
                finished: row.get("host_finished"),
                excluded: row.get("host_excluded"),
                scanning: None,
                remaining_vts_per_host: Default::default(),
            }),
        })
    }

    pub async fn cis_image_state(
        &mut self,
        scan_id: &str,
        image: Image,
    ) -> anyhow::Result<Option<ImageState>> {
        Ok(
            sqlx::query_scalar::<_, String>("SELECT status FROM images WHERE id = ? AND image = ?")
                .bind(scan_id)
                .bind(image.to_string())
                .fetch_optional(&mut *self.conn)
                .await?
                // TODO: handle unwrap
                .map(|x| ImageState::from_str(&x).unwrap()),
        )
    }

    pub async fn cis_set_image_state(
        &mut self,
        image_id: &ImageID,
        state: ImageState,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE images SET status = ? WHERE id = ? AND image = ?")
            .bind(state.as_ref())
            .bind(image_id.id())
            .bind(image_id.image())
            .execute(&mut *self.conn)
            .await?;
        Ok(())
    }

    /// Picks the oldest requested scan and sets it to running, if fewer than `max_running`
    /// scans are running (0 means unlimited).
    ///
    /// Selecting and starting happen in one `UPDATE … RETURNING`, so the limit holds even when
    /// several scheduler ticks run concurrently, and a scan is started at most once.
    /// `host_queued` is set to 1 so that `cis_finish_scans` does not consider the scan finished
    /// before its images are stored; `cis_set_scan_images` resets it.
    pub async fn cis_start_requested_scan(
        &mut self,
        max_running: usize,
    ) -> anyhow::Result<Option<ProcessingImage>> {
        let started: Option<(i64, String)> = sqlx::query_as(
            r#"
            UPDATE scans SET status = 'running', host_queued = 1
            WHERE id = (
                SELECT id FROM scans
                WHERE status = 'requested'
                  AND (?1 = 0 OR (SELECT COUNT(*) FROM scans WHERE status = 'running') < ?1)
                ORDER BY id
                LIMIT 1
            )
            RETURNING id, auth_data
            "#,
        )
        .bind(max_running as i64)
        .fetch_optional(&mut *self.conn)
        .await?;

        let Some((id, auth_data)) = started else {
            return Ok(None);
        };

        // registries are only written when the scan is created
        let registries: Vec<String> = sqlx::query_scalar("SELECT host FROM registry WHERE id = ?")
            .bind(id)
            .fetch_all(&mut *self.conn)
            .await?;

        // decrypted once per scan; only the first credential is used for now (see TODO)
        let credentials = match self.decrypt::<Vec<models::Credential>>(&auth_data).await {
            Ok(c) => Credential::from_models(&c).first().cloned(),
            Err(e) => {
                tracing::warn!("Failed to get credentials, continuing without: {e}");
                None
            }
        };

        Ok(Some(ProcessingImage {
            id: id.to_string(),
            image: registries.iter().map(|r| r.parse()).collect(),
            credentials,
        }))
    }

    async fn cis_scan_credential(&mut self, oid: i64) -> anyhow::Result<Option<Credential>> {
        let auth_data: String = sqlx::query_scalar("SELECT auth_data FROM scans WHERE id = ?")
            .bind(oid)
            .fetch_one(&mut *self.conn)
            .await?;

        match self.decrypt::<Vec<models::Credential>>(&auth_data).await {
            Ok(credentials) => Ok(Credential::from_models(&credentials).into_iter().next()),
            Err(error) => {
                tracing::warn!(oid, %error, "Failed to get credentials, continuing without");
                Ok(None)
            }
        }
    }

    pub async fn cis_claim_images(
        &mut self,
        max_scanning: usize,
        batch_size: usize,
    ) -> anyhow::Result<Vec<(ImageID, Option<Credential>)>> {
        let unlimited = |x: usize| if x == 0 { i64::MAX } else { x as i64 };
        let claimed: Vec<(i64, String)> = sqlx::query_as(
            r#"
            UPDATE images SET status = 'scanning'
            WHERE (id, image) IN (
                SELECT i.id, i.image
                FROM images i JOIN scans s ON s.id = i.id
                WHERE i.status = 'pending'
                ORDER BY s.host_finished, s.id, i.image
                LIMIT MAX(0, MIN(?2, ?1 - (SELECT COUNT(*) FROM images WHERE status = 'scanning')))
            )
            RETURNING id, image"#,
        )
        .bind(unlimited(max_scanning))
        .bind(unlimited(batch_size))
        .fetch_all(&mut *self.conn)
        .await?;

        // decrypt credentials once per scan instead of once per image
        let mut credentials: HashMap<i64, Option<Credential>> = HashMap::new();
        let mut result = Vec::with_capacity(claimed.len());
        for (id, image) in claimed {
            if let std::collections::hash_map::Entry::Vacant(e) = credentials.entry(id) {
                let creds = self.cis_scan_credential(id).await?;
                e.insert(creds);
            }
            result.push((
                ImageID {
                    id: id.to_string(),
                    image,
                },
                credentials[&id].clone(),
            ));
        }
        Ok(result)
    }

    pub async fn cis_schedule(&mut self, oid: i64, action: models::Action) -> anyhow::Result<()> {
        let phase: models::Phase =
            sqlx::query_scalar::<_, String>("SELECT status FROM scans WHERE id = ?")
                .bind(oid)
                .fetch_one(&mut *self.conn)
                .await?
                .parse()?;

        match (&action, &phase) {
            (models::Action::Start, models::Phase::Stored) => {
                tracing::debug!(oid, "changing from stored to requested.");
                sqlx::query(
                    r#"
                    UPDATE scans
                    SET start_time = strftime('%s', 'now'), end_time = NULL, status = 'requested'
                    WHERE id = ?
                    "#,
                )
                .bind(oid)
                .execute(&mut *self.conn)
                .await?;
            }
            (models::Action::Start, models::Phase::Stopped) => {
                tracing::debug!(oid, "resuming stopped scan.");
                // Continue where the scan stopped: not yet resolved scans are requested again,
                // scans with images left are running and fully scanned ones are finished.
                sqlx::query(
                    r#"
                    UPDATE scans
                    SET status = CASE
                        WHEN host_all = 0 THEN 'requested'
                        WHEN host_queued > 0 THEN 'running'
                        WHEN host_dead = 0 THEN 'succeeded'
                        ELSE 'failed'
                    END
                    WHERE id = ?
                    "#,
                )
                .bind(oid)
                .execute(&mut *self.conn)
                .await?;
                sqlx::query(
                    "UPDATE images SET status = 'pending' WHERE id = ? AND status = 'stopped'",
                )
                .bind(oid)
                .execute(&mut *self.conn)
                .await?;
            }
            (models::Action::Stop, models::Phase::Requested | models::Phase::Stored) => {
                tracing::debug!(oid, %phase, "stopping scan.");
                self.cis_set_stopped(oid).await?;
            }
            (models::Action::Stop, models::Phase::Running) => {
                tracing::debug!(oid, "stopping running scan.");
                self.cis_set_stopped(oid).await?;
                // Images already being scanned finish, pending ones are not started anymore.
                sqlx::query(
                    "UPDATE images SET status = 'stopped' WHERE id = ? AND status = 'pending'",
                )
                .bind(oid)
                .execute(&mut *self.conn)
                .await?;
            }
            (action, phase) => {
                tracing::debug!(oid, ?action, %phase, "ignoring schedule action.");
            }
        }
        Ok(())
    }

    pub async fn cis_fail_scan(&mut self, oid: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE scans SET status = 'failed' WHERE id = ?")
            .bind(oid)
            .execute(&mut *self.conn)
            .await?;
        Ok(())
    }

    pub async fn cis_set_scan_images(
        &mut self,
        oid: i64,
        discovered: &DiscoveredImages,
    ) -> anyhow::Result<()> {
        let count = discovered.images.len() + discovered.errors.len();
        sqlx::query(
            r#"
            UPDATE scans
            SET host_all = ?,
                host_queued = 0,
                host_finished = host_finished + ?
            WHERE id = ?
            "#,
        )
        .bind(count as i64)
        .bind(discovered.errors.len() as i64)
        .bind(oid)
        .execute(&mut *self.conn)
        .await?;

        let images = discovered
            .images
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        insert_values_chunked(
            &mut *self.conn,
            "INSERT OR IGNORE INTO images (id, image)",
            |mut b, image| {
                b.push_bind(oid).push_bind(image);
            },
            &images,
            2,
        )
        .await?;

        if count == 0 {
            self.cis_fail_scan(oid).await?;
        }
        Ok(())
    }

    pub async fn cis_finish_scans(&mut self) -> anyhow::Result<u64> {
        let affected = sqlx::query(
            r#"
            UPDATE scans
            SET end_time = strftime('%s', 'now'),
                status = CASE
                            WHEN host_dead = 0 THEN 'succeeded'
                            ELSE 'failed'
                        END
            WHERE status = 'running'
              AND host_queued = 0
              AND NOT EXISTS (
                SELECT 1
                FROM images
                WHERE images.id = scans.id
                  AND status = 'pending'
              )
            "#,
        )
        .execute(&mut *self.conn)
        .await?
        .rows_affected();
        if affected > 0 {
            tracing::debug!(amount = affected, "finished scans");
        }
        Ok(affected)
    }

    async fn cis_set_stopped(&mut self, oid: i64) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE scans SET end_time = strftime('%s', 'now'), status = 'stopped' WHERE id = ?",
        )
        .bind(oid)
        .execute(&mut *self.conn)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use std::{
        str::FromStr,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
    };

    use scannerlib::models;
    use sqlx::{query, query_as, query_scalar};

    use crate::{
        config::SqliteConfiguration,
        container_image_scanner::{
            DiscoveredImages, MIGRATOR,
            image::{Image, ImageState},
            scans_utils::Fakes,
        },
        crypt::{Crypt, Crypter, Encrypted},
        database::sqlite::{
            SqliteDatabase,
            tests::{create_test_pool, create_test_pool_at},
        },
    };

    /// Creates an in-memory container image scanner database.
    pub async fn create_pool() -> Arc<SqliteDatabase> {
        create_test_pool("container-image-scanner", &MIGRATOR).await
    }

    #[tokio::test]
    async fn test_migration() {
        // run all but the latest database migration
        let pool = create_test_pool_at("container-image-scanner", &MIGRATOR, 20260227095952).await;
        let mut conn = pool.acquire().await.unwrap();

        let id = query("INSERT INTO client_scan_map (scan_id, client_id) VALUES (?, ?)")
            .bind("scan1")
            .bind("client1")
            .execute(&mut *conn)
            .await
            .unwrap()
            .last_insert_rowid();

        query("INSERT INTO scans (id, status, host_all, host_queued, host_alive, host_dead) VALUES (?, 'stored', 0, 0, 0, 0)")
            .bind(id)
            .execute(&mut *conn)
            .await
            .unwrap();

        query("INSERT INTO credentials (id, username, password) VALUES (?, ?, ?)")
            .bind(id)
            .bind("user")
            .bind("pass")
            .execute(&mut *conn)
            .await
            .unwrap();

        // run the rest of the migrations
        MIGRATOR.run(&mut *conn).await.unwrap();

        let (oid, scan_id, client_id, auth_data): (i64, String, String, String) =
            query_as("SELECT id, scan_id, client_id, auth_data FROM scans WHERE id = ?")
                .bind(id)
                .fetch_one(&mut *conn)
                .await
                .unwrap();

        assert_eq!(oid, id);
        assert_eq!(scan_id, "scan1");
        assert_eq!(client_id, "client1");

        let encrypted: Encrypted = Encrypted::try_from(auth_data).unwrap();
        // settings exists only after the full migration, so the crypter can be created now
        let crypter = Crypter::from_config(&SqliteConfiguration::default(), &pool)
            .await
            .unwrap();
        let auth_data = crypter.decrypt(encrypted).await.unwrap();
        let credentials = serde_json::from_slice::<Vec<models::Credential>>(&auth_data).unwrap();

        assert_eq!(credentials.len(), 1);
        assert_eq!(
            credentials[0],
            models::Credential {
                service: models::Service::Generic,
                port: None,
                credential_type: models::CredentialType::UP {
                    username: "user".to_string(),
                    password: "pass".to_string(),
                    privilege: None
                }
            }
        )
    }

    #[tokio::test]
    async fn status_failed() {
        let db = create_pool().await;
        let mut conn = db.pool().acquire().await.unwrap();

        let scan_id = "itsamemario";
        let client_id = "Roehrich";
        let id = query("INSERT INTO scans(scan_id, client_id, status, auth_data, host_all, host_queued, host_alive, host_dead) VALUES (?, ?, 'running', '', 3, 0, 2, 1)")
            .bind(scan_id)
            .bind(client_id)
            .execute(&mut *conn)
            .await
            .unwrap()
            .last_insert_rowid();

        db.conn().await.unwrap().cis_finish_scans().await.unwrap();

        let status: String = query_scalar("SELECT status FROM scans WHERE id = ?")
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(&status, "failed");
    }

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
        let db = fakes.db();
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
            let mut tx = db.tx().await.unwrap();
            tx.cis_set_scan_images(scan_id.parse().unwrap(), &discovered)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            ids.push(scan_id);
        }
        let validate = async |rounds, ids| {
            for _ in 0..rounds {
                for id in &ids {
                    let mut conn = db.conn().await.unwrap();
                    let mut requested = conn.cis_claim_images(0, 1).await.unwrap();
                    assert_eq!(requested.len(), 1);
                    let rid = requested.pop().unwrap().0;
                    assert_eq!(id, &rid.id);
                    // mark as failed to trigger host_finished trigger
                    conn.cis_set_image_state(&rid, ImageState::Failed)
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
