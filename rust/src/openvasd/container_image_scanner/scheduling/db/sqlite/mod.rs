// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use sqlx::SqlitePool;

use crate::database::dao::DAOHandler;

pub mod images;
pub mod preferences;
pub mod scan;
pub use crate::database::sqlite::results::DBResults;

pub type DataBase = SqlitePool;

#[derive(Debug, Clone)]
pub struct DB<'o, T> {
    pub input: T,
    pub pool: &'o DataBase,
}

impl<'o, T> DB<'o, T> {
    pub fn new(pool: &'o DataBase, input: T) -> DB<'o, T> {
        DB { input, pool }
    }
}

impl<'o, T> DAOHandler<&'o DataBase, T> for DB<'o, T> {
    fn db(&self) -> &'o DataBase {
        self.pool
    }

    fn input(&self) -> &T {
        &self.input
    }

    fn inner(self) -> (&'o DataBase, T) {
        (self.pool, self.input)
    }
}

#[cfg(test)]
pub mod tests {
    use scannerlib::models::{self, Phase};
    use sqlx::{SqlitePool, query, query_as, query_scalar};

    use crate::{
        config::SqliteConfiguration,
        container_image_scanner::{MIGRATOR, scheduling::db::scan::DBScan},
        crypt::{Crypt, Crypter, Encrypted},
        database::{
            dao::RetryExec,
            sqlite::{
                DbGuard,
                tests::{assert_db_consistent, create_test_pool, dump_query, dump_table},
            },
        },
    };

    pub async fn create_pool() -> (SqlitePool, DbGuard) {
        create_test_pool("container-image-scanner", &MIGRATOR, None).await
    }

    pub async fn create_pool_with_version(version: i64) -> (SqlitePool, DbGuard) {
        create_test_pool("container-image-scanner", &MIGRATOR, Some(version)).await
    }

    #[tokio::test]
    async fn test_migration() {
        // run all but the latest database migration
        let (pool, _guard) = create_pool_with_version(20260227095952).await;

        let id = query("INSERT INTO client_scan_map (scan_id, client_id) VALUES (?, ?)")
            .bind("scan1")
            .bind("client1")
            .execute(&pool)
            .await
            .unwrap()
            .last_insert_rowid();

        query("INSERT INTO scans (id, status, host_all, host_queued, host_alive, host_dead) VALUES (?, 'stored', 0, 0, 0, 0)")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();

        query("INSERT INTO credentials (id, username, password) VALUES (?, ?, ?)")
            .bind(id)
            .bind("user")
            .bind("pass")
            .execute(&pool)
            .await
            .unwrap();

        // run the rest of the migrations
        MIGRATOR.run(&pool).await.unwrap();
        let crypter = Crypter::from_config(&SqliteConfiguration::default(), &pool)
            .await
            .unwrap();

        let (oid, scan_id, client_id, auth_data): (i64, String, String, String) =
            query_as("SELECT id, scan_id, client_id, auth_data FROM scans WHERE id = ?")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(oid, id);
        assert_eq!(scan_id, "scan1");
        assert_eq!(client_id, "client1");

        let encrypted: Encrypted = Encrypted::try_from(auth_data).unwrap();
        let auth_data = crypter.decrypt(encrypted).await.unwrap();
        let credentials = serde_json::from_slice::<Vec<models::Credential>>(&auth_data).unwrap();

        assert_eq!(credentials.len(), 1);
        assert_eq!(
            credentials[0],
            models::Credential {
                service: models::Service::Generic,
                port: None,
                hosts: None,
                credential_type: models::CredentialType::UP {
                    username: "user".to_string(),
                    password: "pass".to_string(),
                    privilege: None
                }
            }
        )
    }

    // The last migration before the database normalization.
    const PRE_NORMALIZE_VERSION: i64 = 20260227095952;

    // Four scans covering every branch of the credentials conversion and entries in every table
    // that references a scan.
    const SEED_PRE_NORMALIZE: &str = r#"
        INSERT INTO client_scan_map (id, client_id, scan_id) VALUES
            (7, 'client1', 'scan1'),
            (3, 'client2', 'scan2'),
            (9, 'client3', 'scan3'),
            (11, 'client4', 'scan4');

        INSERT INTO scans (id, created_at, start_time, end_time, host_all, host_excluded,
                           host_dead, host_alive, host_queued, host_finished, status) VALUES
            (7, '2026-01-02 03:04:05', 100, 200, 3, 0, 0, 1, 0, 1, 'succeeded'),
            (3, '2026-02-03 04:05:06', 300, 0, 1, 0, 1, 0, 0, 1, 'running'),
            (9, '2026-03-04 05:06:07', 0, 0, 0, 0, 0, 0, 0, 0, 'stored'),
            (11, '2026-04-05 06:07:08', 0, 0, 0, 0, 0, 0, 0, 0, 'requested');

        -- 7: regular credentials with special characters
        -- 3: missing password
        -- 9: missing username
        -- 11: no credentials at all
        INSERT INTO credentials (id, username, password) VALUES
            (7, 'user', 'p@ss w"ord ü'),
            (3, 'nopw', NULL),
            (9, NULL, 'orphan password');

        INSERT INTO registry (id, host) VALUES
            (7, 'registry.example.com'),
            (3, 'localhost:5000');

        INSERT INTO images (id, image, status) VALUES
            (7, 'registry.example.com/a:latest', 'succeeded'),
            (7, 'registry.example.com/b:1', 'pending'),
            (3, 'localhost:5000/c', 'failed');

        INSERT INTO timed_layer (layer_index, scan_id, image, kind, micro_seconds) VALUES
            (0, 7, 'registry.example.com/a:latest', 'download', 123),
            (0, 7, 'registry.example.com/a:latest', 'extraction', NULL),
            (1, 3, 'localhost:5000/c', 'download', 5);

        INSERT INTO results (scan_id, id, type, ip_address, hostname, oid, port, protocol, message,
                             detail_name, detail_value, source_type, source_name, source_description) VALUES
            (7, 0, 'host_detail', NULL, 'registry.example.com/a:latest', NULL, NULL, NULL, NULL,
                'OS', 'debian', 'container-image-scanner', 'source', 'description'),
            (7, 1, 'alarm', NULL, 'registry.example.com/a:latest', '1.3.6.1.4.1.25623.1.1.2', NULL, NULL,
                'Vulnerable package: libfoo', NULL, NULL, NULL, NULL, NULL),
            (3, 0, 'error', NULL, 'localhost:5000/c', NULL, NULL, NULL, 'unable to download', NULL, NULL,
                NULL, NULL, NULL);

        INSERT INTO preferences (id, key, value) VALUES
            (7, 'accept_invalid_certs', 'true'),
            (3, 'registry_allow_insecure', 'false');
    "#;

    // Tables whose content must be copied unchanged by the normalization.
    const NORMALIZE_UNCHANGED_TABLES: &[&str] = &[
        "registry",
        "images",
        "timed_layer",
        "results",
        "preferences",
    ];

    fn up_credential(username: &str, password: &str) -> models::Credential {
        models::Credential {
            service: models::Service::Generic,
            port: None,
            hosts: None,
            credential_type: models::CredentialType::UP {
                username: username.to_string(),
                password: password.to_string(),
                privilege: None,
            },
        }
    }

    #[tokio::test]
    async fn test_migration_normalize_keeps_all_data() {
        let (pool, _guard) = create_pool_with_version(PRE_NORMALIZE_VERSION).await;
        sqlx::raw_sql(SEED_PRE_NORMALIZE)
            .execute(&pool)
            .await
            .unwrap();

        let mut before = Vec::new();
        for table in NORMALIZE_UNCHANGED_TABLES {
            let rows = dump_table(&pool, table).await;
            assert!(!rows.is_empty(), "seed data for `{table}` is missing");
            before.push(rows);
        }
        let scans_before = dump_query(
            &pool,
            "SELECT json_array(s.id, c.client_id, c.scan_id, s.created_at, s.start_time, s.end_time,
                               s.host_dead, s.host_alive, s.host_queued, s.host_excluded, s.host_all,
                               s.host_finished, s.status)
             FROM scans s JOIN client_scan_map c ON s.id = c.id",
        )
        .await;
        assert_eq!(scans_before.len(), 4);

        MIGRATOR.run(&pool).await.unwrap();
        assert_db_consistent(&pool).await;

        for (table, before) in NORMALIZE_UNCHANGED_TABLES.iter().zip(before) {
            assert_eq!(
                dump_table(&pool, table).await,
                before,
                "content of `{table}` changed during migration"
            );
        }

        let scans_after = dump_query(
            &pool,
            "SELECT json_array(id, client_id, scan_id, created_at, start_time, end_time,
                               host_dead, host_alive, host_queued, host_excluded, host_all,
                               host_finished, status)
             FROM scans",
        )
        .await;
        assert_eq!(scans_after, scans_before);

        let old_tables: i64 = query_scalar(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('client_scan_map', 'credentials', 'scans_new')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(old_tables, 0, "temporary or obsolete tables left behind");

        // the credentials table is converted into version 0 auth_data
        let crypter = Crypter::from_config(&SqliteConfiguration::default(), &pool)
            .await
            .unwrap();
        let cases = [
            (7, vec![up_credential("user", "p@ss w\"ord ü")]),
            (3, vec![up_credential("nopw", "")]),
            (9, vec![]),
            (11, vec![]),
        ];
        for (id, expected) in cases {
            let auth_data: String = query_scalar("SELECT auth_data FROM scans WHERE id = ?")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert!(
                auth_data.starts_with("0 "),
                "scan {id}: expected unencrypted version 0 auth_data, got `{auth_data}`"
            );
            let encrypted = Encrypted::try_from(auth_data).unwrap();
            let decrypted = crypter.decrypt(encrypted).await.unwrap();
            let credentials: Vec<models::Credential> = serde_json::from_slice(&decrypted)
                .unwrap_or_else(|e| {
                    panic!(
                        "scan {id}: invalid credentials json `{}`: {e}",
                        String::from_utf8_lossy(&decrypted)
                    )
                });
            assert_eq!(credentials, expected, "scan {id}");
        }
    }

    #[tokio::test]
    async fn test_migration_normalize_cascades_after_migration() {
        let (pool, _guard) = create_pool_with_version(PRE_NORMALIZE_VERSION).await;
        sqlx::raw_sql(SEED_PRE_NORMALIZE)
            .execute(&pool)
            .await
            .unwrap();
        MIGRATOR.run(&pool).await.unwrap();

        // deleting a scan must remove every dependent row of that scan and nothing else
        query("DELETE FROM scans WHERE id = 7")
            .execute(&pool)
            .await
            .unwrap();

        for table in NORMALIZE_UNCHANGED_TABLES {
            let column = match *table {
                "results" | "timed_layer" => "scan_id",
                _ => "id",
            };
            let (deleted, remaining): (i64, i64) = query_as(sqlx::AssertSqlSafe(format!(
                "SELECT coalesce(sum({column} = 7), 0), coalesce(sum({column} = 3), 0) FROM \"{table}\""
            )))
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(deleted, 0, "`{table}` rows of the deleted scan remain");
            assert!(
                remaining > 0,
                "`{table}` rows of the other scan were deleted"
            );
        }
        assert_db_consistent(&pool).await;
    }

    #[tokio::test]
    async fn status_failed() {
        let (pool, _guard) = create_pool().await;

        let scan_id = "itsamemario";
        let client_id = "Roehrich";
        let id = query("INSERT INTO scans(scan_id, client_id, status, auth_data, host_all, host_queued, host_alive, host_dead) VALUES (?, ?, 'running', '', 3, 0, 2, 1)")
            .bind(scan_id)
            .bind(client_id)
            .execute(&pool)
            .await
            .unwrap()
            .last_insert_rowid();

        DBScan::new(&pool, Phase::Succeeded)
            .retry_exec()
            .await
            .unwrap();

        let status: String = query_scalar("SELECT status FROM scans WHERE id = ?")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(&status, "failed");
    }
}
