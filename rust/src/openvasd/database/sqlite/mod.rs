// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use std::fs::Permissions;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::str::FromStr;

use scannerlib::SQLITE_LIMIT_VARIABLE_NUMBER;
use sqlx::Connection;
use sqlx::query::QueryAs;

use sqlx::{
    FromRow, IntoArguments, Pool, QueryBuilder, Sqlite, SqliteConnection, SqlitePool,
    migrate::Migrator,
    query::{Query, QueryScalar},
    query_builder::Separated,
    sqlite::{SqliteQueryResult, SqliteRow},
};

use crate::config::{Config, DBLocation};
use crate::database::dao::{DAOError, DAOHandler, DBViolation, InfrastructureReason};

pub mod results;
pub mod scan_storage;
pub mod scans;
pub mod state_change;
pub mod vts;

pub type DataBase = SqlitePool;

static MIGRATOR: Migrator = sqlx::migrate!();

pub async fn init(config: &Config) -> anyhow::Result<SqlitePool> {
    let pool = create_pool(&config.storage.to_sqlite_cfg(), "openvasd").await?;
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

pub async fn create_pool(
    config: &crate::config::SqliteConfiguration,
    name: &str,
) -> anyhow::Result<Pool<Sqlite>> {
    use sqlx::{
        Sqlite,
        pool::PoolOptions,
        sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    };

    if let Some(parent) = config.location.path(name)?.parent() {
        match std::fs::create_dir_all(parent) {
            Ok(_) => (),
            Err(e)
                if e.kind() == ErrorKind::AlreadyExists
                    && matches!(config.location, DBLocation::InMemory) =>
            {
                if let Err(e) = std::fs::remove_dir_all(parent) {
                    tracing::warn!("failed to cleanup database: {e}");
                }
            }
            Err(_) => return Err(anyhow::anyhow!("Failed to create dir at: {parent:?}")),
        }

        // Prevent access for anyone but the user
        std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }

    if config.max_connections.is_some() {
        tracing::warn!("The max_connections option has been deprecated");
    }

    // This setup supports 1 WRITE and N READ operations at the same time.
    // With WAL (Write-Ahead Logging) active each WRITE transaction is first written into a `-wal`
    // file before being transferred into the database at a checkout (which is not the commit).
    // This means that READ transactions can run at the same time and get the previous state of
    // the database.
    // If a second WRITE operation is trying to start it will wait for `busy_timeout` before failing.
    //
    // WARNING: The `busy_timeout` can be ignored by sqlite in situations when it is impossible to wait.
    // Instead the operation will fail immediately with an `SQLITE_BUSY` error.
    // This most importantly affects `DEFERRED` transactions that start with a READ statement and later
    // have to upgrade to a WRITE transaction.
    //
    // IF A TRANSACTION HAS TO WRITE DATA ALWAYS START AN IMMEDIATE TRANSACTION TO UTILIZE THE BUSY_TIMEOUT.
    let options = SqliteConnectOptions::from_str(&config.location.sqlite_address(name)?)?
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(config.busy_timeout)
        // Only in effect in shared-cache mode, readers and writers don't block each other.
        // Safeguard for real inmemory storage, NOOP otherwise.
        .pragma("read_uncommitted", "true")
        // Although this can lead to data loss in the case that the application crashes, we usually
        // need to restart that scan anyway.
        .synchronous(SqliteSynchronous::Off)
        .create_if_missing(true);

    // Due to the speed of /dev/shm the pool initialization can run into raceconditions.
    // That's why we use a throwaway connection to establish the database file first.
    let _ = SqliteConnection::connect_with(&options).await?;

    PoolOptions::<Sqlite>::new()
        // To prevent losing a in-memory DB we have to override max_lifetime and idle_timeout.
        // It seems that min_connections is not reliable enough for now to ensure at least one
        // connection being open.
        .max_lifetime(None)
        .idle_timeout(None)
        // scheduler + HTTP api
        .min_connections(2)
        .connect_with(options)
        .await
        .map_err(|e| e.into())
}

#[derive(Debug, Clone)]
pub struct OpenVASDDB<'o, T> {
    pub input: T,
    pub pool: &'o DataBase,
}

impl<'o, T> OpenVASDDB<'o, T> {
    pub fn new(pool: &'o DataBase, input: T) -> OpenVASDDB<'o, T> {
        OpenVASDDB { input, pool }
    }
}

impl<'o, T> DAOHandler<&'o DataBase, T> for OpenVASDDB<'o, T> {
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

pub async fn insert_values_chunked<'args, T, E, F>(
    executor: &mut E,
    query: &str,
    mut push_value: F,
    values: &'args [T],
    num_args: usize,
) -> Result<(), sqlx::Error>
where
    for<'e> &'e mut E: sqlx::Executor<'e, Database = Sqlite>,
    F: for<'qb> FnMut(Separated<'qb, Sqlite, &'static str>, &'args T),
{
    if values.is_empty() {
        return Ok(());
    }

    if num_args == 0 {
        return Err(sqlx::Error::Protocol(
            "insert_values_chunked: num_args must be greater than zero".into(),
        ));
    }

    for chunk in values.chunks(SQLITE_LIMIT_VARIABLE_NUMBER / num_args) {
        let mut builder = QueryBuilder::new(query);
        builder.push_values(chunk, &mut push_value);
        let query = builder.build();
        query.execute(&mut *executor).await?;
    }

    Ok(())
}

/// Contains a single connection to be used and allows replacing that connection on certain errors.
///
///
/// Unfortunately we have the issue that sqlite implementation of sqlx enforces DEFERRED mode,
/// meaning if another transaction hits the DB first it gets prioritized although another one was
/// started previously.
///
/// Additionally the implementation of SqliteConnection does not have a way to enforce an order
/// artificially and also doesn't allow cache control.
///
/// That's why we need to enforce for critical operations to happen on the same connection and
/// handled mutually exclusive usually enforced by a mutex.
///
///
#[derive(Debug)]
pub struct SqliteConnectionContainer {
    pool: SqlitePool,
    current_connection: SqliteConnection,
    max_retries: usize,
}

macro_rules! retry_sql_connection_call {
    ($self:ident, $f:expr) => {{
        let mut tries = 0;
        loop {
            //sqlx::query("BEGIN IMMEDIATE").execute($self.connection()).await?;
            let result = $f($self.connection()).await;
            //sqlx::query("COMMIT").execute($self.connection()).await?;

            match result {
                Err(sqlx::Error::Io(io)) if tries < $self.max_retries => {
                    tracing::warn!(error=%io, "replace connection based on IO error");
                    $self.replace_connection().await?;
                    tries += 1;
                }
                other => {
                    return other;
                },
            }

        }
    }};
}

impl SqliteConnectionContainer {
    pub async fn init(pool: SqlitePool) -> Result<Self, sqlx::error::Error> {
        let current_connection = pool.acquire().await?.detach();
        Ok(Self {
            pool,
            current_connection,
            max_retries: 3,
        })
    }

    pub fn connection(&mut self) -> &mut SqliteConnection {
        &mut self.current_connection
    }

    async fn replace_connection(&mut self) -> Result<(), sqlx::error::Error> {
        self.current_connection = self.pool.acquire().await?.detach();
        use sqlx::Connection;
        self.current_connection.clear_cached_statements().await?;
        Ok(())
    }

    pub async fn fetch_one<'a, F, A>(&'a mut self, q: F) -> Result<SqliteRow, sqlx::error::Error>
    where
        F: Fn() -> Query<'a, Sqlite, A>,
        A: 'a + IntoArguments<Sqlite>,
    {
        retry_sql_connection_call!(self, |c| q().fetch_one(c))
    }

    pub async fn fetch_one_scalar<'a, F, O, A>(&'a mut self, q: F) -> Result<O, sqlx::error::Error>
    where
        F: Fn() -> QueryScalar<'a, Sqlite, O, A>,
        O: Send + Unpin,
        A: 'a + IntoArguments<Sqlite>,
        (O,): Send + Unpin + for<'r> FromRow<'r, SqliteRow>,
    {
        retry_sql_connection_call!(self, |c| q().fetch_one(c))
    }

    pub async fn fetch_all_scalar<'a, F, O, A>(
        &'a mut self,
        q: F,
    ) -> Result<Vec<O>, sqlx::error::Error>
    where
        F: Fn() -> QueryScalar<'a, Sqlite, O, A>,
        O: Send + Unpin,
        A: 'a + IntoArguments<Sqlite>,
        (O,): Send + Unpin + for<'r> FromRow<'r, SqliteRow>,
    {
        retry_sql_connection_call!(self, |c| q().fetch_all(c))
    }

    pub async fn fetch_all_rows<'a, F, O, A>(
        &'a mut self,
        q: F,
    ) -> Result<Vec<O>, sqlx::error::Error>
    where
        F: Fn() -> QueryAs<'a, Sqlite, O, A>,
        A: 'a + IntoArguments<Sqlite>,
        O: Send + Unpin + for<'r> FromRow<'r, SqliteRow>,
    {
        retry_sql_connection_call!(self, |c| q().fetch_all(c))
    }

    pub async fn execute<'a, F, A>(
        &'a mut self,
        q: F,
    ) -> Result<SqliteQueryResult, sqlx::error::Error>
    where
        F: Fn() -> Query<'a, Sqlite, A>,
        A: 'a + IntoArguments<Sqlite>,
    {
        retry_sql_connection_call!(self, |c| q().execute(c))
    }
}

impl From<sqlx::error::ErrorKind> for DBViolation {
    fn from(value: sqlx::error::ErrorKind) -> Self {
        match value {
            sqlx::error::ErrorKind::UniqueViolation => Self::UniqueViolation,
            sqlx::error::ErrorKind::ForeignKeyViolation => Self::ForeignKeyViolation,
            sqlx::error::ErrorKind::NotNullViolation => Self::NotNullViolation,
            sqlx::error::ErrorKind::CheckViolation => Self::CheckViolation,
            _ => Self::Unknown,
        }
    }
}

impl From<sqlx::Error> for DAOError {
    fn from(value: sqlx::Error) -> Self {
        use sqlx::error::ErrorKind::*;
        match &value {
            sqlx::Error::Database(be)
                if matches!(
                    be.kind(),
                    UniqueViolation | ForeignKeyViolation | NotNullViolation | CheckViolation
                ) =>
            {
                Self::DBViolation(be.kind().into())
            }
            sqlx::Error::Database(be) if be.code().is_some() => {
                let code: i64 = be
                    .code()
                    .map(|x| x.parse())
                    .filter(|x| x.is_ok())
                    .map(|x| x.unwrap())
                    .unwrap_or_default();
                // 5,   https://sqlite.org/rescode.html#busy
                // 6,   https://sqlite.org/rescode.html#locked
                // 513, https://sqlite.org/rescode.html#error_retry
                // 517, https://sqlite.org/rescode.html#busy_snapshot
                // 773, https://sqlite.org/rescode.html#busy_timeout

                Self::Infrastructure(match code {
                    5 | 261 | 517 | 773 => InfrastructureReason::Busy,
                    6 | 262 | 518 => InfrastructureReason::Locked,
                    513 => InfrastructureReason::RetryError(value.to_string()),
                    _ => InfrastructureReason::Error(value.to_string()),
                })
            }
            sqlx::Error::RowNotFound => DAOError::NotFound,
            error => {
                tracing::warn!(%error, "Unexpected sqlx::Error.");
                DAOError::Infrastructure(InfrastructureReason::Error(value.to_string()))
            }
        }
    }
}

pub struct DbGuard {
    pool: SqlitePool,
}

impl DbGuard {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl Drop for DbGuard {
    fn drop(&mut self) {
        let keep_failed_db =
            std::thread::panicking() && std::env::var("KEEP_TEST_DB").is_ok_and(|x| x == "true");

        // scanner and container-image-scanner share the same parent directory in /dev/shm
        if !keep_failed_db
            && let Some(path) = self.pool.connect_options().get_filename().parent()
            && path.starts_with("/dev/shm/")
        {
            let active_connections = self.pool.size().saturating_sub(self.pool.num_idle() as u32);
            if active_connections > 0 {
                tracing::debug!(active_connections, "DB connections active at shutdown");
            }

            if let Err(e) = std::fs::remove_dir_all(path) {
                tracing::warn!("failed to cleanup database: {e}");
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::str::FromStr;

    use sqlx::{
        Sqlite, SqlitePool, migrate::Migrator, pool::PoolOptions, sqlite::SqliteConnectOptions,
    };

    use crate::{
        config::DBLocation,
        database::sqlite::{DbGuard, MIGRATOR},
    };

    pub async fn create_test_pool(
        name: &str,
        migrator: &Migrator,
        version: Option<i64>,
    ) -> (SqlitePool, DbGuard) {
        if let Some(parent) = DBLocation::InMemory.path(name).unwrap().parent() {
            std::fs::create_dir_all(parent).expect("expected database directory in shm")
        }

        let options =
            SqliteConnectOptions::from_str(&DBLocation::InMemory.sqlite_address(name).unwrap())
                .unwrap()
                .create_if_missing(true);

        let pool = PoolOptions::<Sqlite>::new()
            .connect_with(options)
            .await
            .expect("inmemory database must be available");

        if let Some(version) = version {
            migrator
                .run_to(version, &pool)
                .await
                .expect("need migrated database scheme");
        } else {
            migrator
                .run(&pool)
                .await
                .expect("need migrated database scheme");
        };

        let guard = DbGuard::new(pool.clone());
        (pool, guard)
    }

    async fn create_pool_with_version(version: i64) -> (SqlitePool, DbGuard) {
        create_test_pool("openvasd", &super::MIGRATOR, Some(version)).await
    }

    // Returns the result of `sqlite` as a sorted list of strings.
    pub async fn dump_query(pool: &SqlitePool, sql: &str) -> Vec<String> {
        let mut rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
            .fetch_all(pool)
            .await
            .unwrap_or_else(|e| panic!("unable to dump `{sql}`: {e}"));
        rows.sort();
        rows
    }

    // Returns every row of `table` as a JSON array of all its columns, in column order.
    pub async fn dump_table(pool: &SqlitePool, table: &str) -> Vec<String> {
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info(?) ORDER BY cid")
                .bind(table)
                .fetch_all(pool)
                .await
                .unwrap();
        assert!(!columns.is_empty(), "table `{table}` does not exist");
        let columns = columns
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        dump_query(
            pool,
            &format!("SELECT json_array({columns}) FROM \"{table}\""),
        )
        .await
    }

    // Asserts invariants that must hold after every migration.
    pub async fn assert_db_consistent(pool: &SqlitePool) {
        let mut conn = pool.acquire().await.unwrap();

        let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(&mut *conn)
            .await
            .unwrap();
        assert_eq!(integrity, vec!["ok".to_string()], "integrity check failed");

        let (violations, details): (i64, Option<String>) = sqlx::query_as(
            r#"SELECT count(*), group_concat("table" || ' -> ' || parent, ', ')
               FROM pragma_foreign_key_check"#,
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert_eq!(violations, 0, "foreign key violations: {details:?}");

        let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(
            foreign_keys, 1,
            "foreign keys must be enabled after migrations"
        );
    }

    // The last migration before the database normalization.
    const PRE_NORMALIZE_VERSION: i64 = 20261001130000;

    // Two scans with entries in every table that references a scan.
    const SEED_PRE_NORMALIZE: &str = r#"
        INSERT INTO client_scan_map (id, client_id, scan_id) VALUES
            (7, 'client1', 'scan1'),
            (3, 'client2', 'scan2');

        INSERT INTO scans (id, created_at, start_time, end_time, host_dead, host_alive,
                           host_queued, host_excluded, host_all, status, auth_data) VALUES
            (7, '2026-01-02 03:04:05', 100, 200, 1, 2, 3, 4, 10, 'succeeded', 'AQIDBAUGBwgJCgsM aFEf'),
            (3, '2026-02-03 04:05:06', 300, NULL, 0, 0, 5, 0, 5, 'running', '2 ZWZnaGlqa2xtbm9w VFCf');

        INSERT INTO preferences (id, key, value) VALUES
            (7, 'max_hosts', '20'),
            (7, 'timeout', '60'),
            (3, 'max_hosts', '1');

        INSERT INTO ports (id, protocol, start, end, alive) VALUES
            (7, 'tcp', 22, NULL, false),
            (7, 'udp', 100, 200, true),
            (3, 'udp_tcp', 1, 65535, false);

        INSERT INTO alive_methods (id, method) VALUES
            (7, 'icmp'),
            (7, 'tcp_syn'),
            (3, 'arp');

        INSERT INTO hosts (id, host) VALUES
            (7, '192.168.0.1'),
            (7, 'example.com'),
            (3, '10.0.0.0/24');

        INSERT INTO host_scanning (id, host_ip, progress) VALUES
            (7, '192.168.0.1', 50),
            (3, '10.0.0.1', 10);

        INSERT INTO vts (id, vt) VALUES
            (7, '1.3.6.1.4.1.25623.1.0.10001'),
            (7, '1.3.6.1.4.1.25623.1.0.10002'),
            (3, '1.3.6.1.4.1.25623.1.0.10001');

        INSERT INTO vt_parameters (id, vt, param_id, param_value) VALUES
            (7, '1.3.6.1.4.1.25623.1.0.10001', 1, 'yes'),
            (7, '1.3.6.1.4.1.25623.1.0.10001', 2, NULL),
            (3, '1.3.6.1.4.1.25623.1.0.10001', 1, 'no');

        INSERT INTO results (scan_id, id, type, ip_address, hostname, oid, port, protocol, message,
                             detail_name, detail_value, source_type, source_name, source_description) VALUES
            (7, 0, 'alarm', '192.168.0.1', 'host1', '1.3.6.1.4.1.25623.1.0.10001', 22, 'tcp', 'message',
                NULL, NULL, NULL, NULL, NULL),
            (7, 1, 'host_detail', '192.168.0.1', 'host1', '1.3.6.1.4.1.25623.1.0.10002', NULL, NULL, NULL,
                'OS', 'linux', 'nvt', 'source', 'description'),
            (3, 0, 'log', '10.0.0.1', NULL, '1.3.6.1.4.1.25623.1.0.10001', 80, 'tcp', 'log message',
                NULL, NULL, NULL, NULL, NULL);

        INSERT INTO resolved_hosts (id, original_host, resolved_host, kind, scan_status, host_status) VALUES
            (7, 'example.com', '93.184.216.34', 'dns', 'succeeded', 'alive'),
            (7, '192.168.0.1', '192.168.0.1', 'ipv4', 'scanning', 'unknown'),
            (3, '10.0.0.0/24', '10.0.0.1', 'ipv4', 'queued', 'unknown');

        INSERT INTO knowledge_base_items (id, client_scan_id, host, key, value) VALUES
            (1, 7, '192.168.0.1', 'Host/OS', 'linux'),
            (2, 7, '93.184.216.34', 'Ports/tcp/80', '1'),
            (5, 3, '10.0.0.1', 'Host/dead', NULL);
    "#;

    // Tables whose content must be copied unchanged by the normalization.
    const NORMALIZE_UNCHANGED_TABLES: &[&str] = &[
        "preferences",
        "ports",
        "alive_methods",
        "hosts",
        "host_scanning",
        "vts",
        "vt_parameters",
        "results",
        "resolved_hosts",
        "knowledge_base_items",
    ];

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
                               s.status, s.auth_data)
             FROM scans s JOIN client_scan_map c ON s.id = c.id",
        )
        .await;
        assert_eq!(scans_before.len(), 2);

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
                               status, auth_data)
             FROM scans",
        )
        .await;
        assert_eq!(scans_after, scans_before);

        let host_finished: Vec<i64> = sqlx::query_scalar("SELECT host_finished FROM scans")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(host_finished, vec![0, 0]);

        let old_tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sqlite_master WHERE name = 'client_scan_map' OR name LIKE '%\\_new' ESCAPE '\\'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(old_tables, 0, "temporary or obsolete tables left behind");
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
        sqlx::query("DELETE FROM scans WHERE id = 7")
            .execute(&pool)
            .await
            .unwrap();

        for table in NORMALIZE_UNCHANGED_TABLES {
            let column = match *table {
                "results" => "scan_id",
                "knowledge_base_items" => "client_scan_id",
                _ => "id",
            };
            let (deleted, remaining): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
    async fn test_migration() {
        // run all but the latest database migration
        let (pool, _guard) = create_pool_with_version(20261001130000).await;

        let id = sqlx::query("INSERT INTO client_scan_map (scan_id, client_id) VALUES (?, ?)")
            .bind("scan1")
            .bind("client1")
            .execute(&pool)
            .await
            .unwrap()
            .last_insert_rowid();

        sqlx::query("INSERT INTO scans (id, auth_data, status, host_all, host_queued, host_alive, host_dead) VALUES (?, '', 'stored', 0, 0, 0, 0)")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();

        // run the rest of the migrations
        MIGRATOR.run(&pool).await.unwrap();

        let (oid, scan_id, client_id): (i64, String, String) =
            sqlx::query_as("SELECT id, scan_id, client_id FROM scans WHERE id = ?")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(oid, id);
        assert_eq!(scan_id, "scan1");
        assert_eq!(client_id, "client1");
    }
}
