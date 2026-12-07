// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use std::{collections::HashMap, ops::DerefMut};

use futures::StreamExt;
use scannerlib::models::{self, AliveTestMethods, Parameter};
use sqlx::{Row, SqliteConnection, query, query_scalar, sqlite::SqliteRow, types::Json};

use crate::{
    api::{error::ApiError, stream::StreamResult},
    crypt::{self},
    database::{dao::DAOError, sqlite::insert_values_chunked},
};

pub enum ScanIdentifier {
    Oid(i64),
    ScanId(String),
    ClientScanId(String, String),
}

impl From<i64> for ScanIdentifier {
    fn from(value: i64) -> Self {
        Self::Oid(value)
    }
}

impl From<String> for ScanIdentifier {
    fn from(value: String) -> Self {
        Self::ScanId(value)
    }
}

impl From<(String, String)> for ScanIdentifier {
    fn from(value: (String, String)) -> Self {
        Self::ClientScanId(value.0, value.1)
    }
}

#[derive(sqlx::FromRow, Debug)]
struct ScanningHost {
    pub host_ip: String,
    pub progress: i32,
}

fn row_to_models_status(
    scan_row: SqliteRow,
    scanning_hosts_rows: Vec<ScanningHost>,
) -> models::Status {
    let excluded = scan_row.get("host_excluded");
    let dead = scan_row.get("host_dead");
    let alive = scan_row.get("host_alive");
    let finished = excluded + dead + alive;

    let host_progress: HashMap<String, i32> = scanning_hosts_rows
        .into_iter()
        .map(|sh| (sh.host_ip, sh.progress))
        .collect();

    let host_info = models::HostInfo {
        all: scan_row.get("host_all"),
        excluded,
        dead,
        alive,
        queued: scan_row.get("host_queued"),
        finished,
        scanning: Some(host_progress),
        remaining_vts_per_host: Default::default(),
    };
    models::Status {
        start_time: scan_row.get("start_time"),
        end_time: scan_row.get("end_time"),
        // should never fail as we just allow parseable values to be stored in the DB
        status: scan_row.get::<String, _>("status").parse().unwrap(),
        host_info: Some(host_info),
    }
}

impl super::SqliteDatabase {
    /// Streams the ids of all scans owned by `client_id`.
    ///
    /// Uses `Executor::fetch` on `&Pool` directly: unlike `Query::fetch` it does not tie the
    /// stream to the lifetime of the pool reference (the pool is cloned internally), so the
    /// returned stream is `'static` and can be used as a response body.
    pub fn get_scans(&self, client_id: String) -> StreamResult<String, ApiError> {
        let query =
            query("SELECT scan_id FROM scans WHERE client_id = ? ORDER BY id").bind(client_id);
        let stream = sqlx::Executor::fetch(self.pool(), query).map(|row| {
            row.and_then(|row| row.try_get::<String, _>("scan_id"))
                .map_err(|e| ApiError::Database(e.into()))
        });
        Box::pin(stream)
    }
}

impl<'a, C> super::Session<'a, C>
where
    C: DerefMut<Target = SqliteConnection> + Send,
{
    pub async fn id_to_oid<T>(&mut self, id: T) -> anyhow::Result<i64>
    where
        T: Into<ScanIdentifier>,
    {
        let query = match id.into() {
            ScanIdentifier::Oid(oid) => return Ok(oid),
            ScanIdentifier::ScanId(scan_id) => {
                sqlx::query_scalar("SELECT id FROM scans WHERE scan_id = ?").bind(scan_id)
            }
            ScanIdentifier::ClientScanId(client_id, scan_id) => {
                sqlx::query_scalar("SELECT id FROM scans WHERE scan_id = ? AND client_id = ?")
                    .bind(scan_id)
                    .bind(client_id)
            }
        };

        let oid = query.fetch_one(&mut *self.conn).await?;
        Ok(oid)
    }

    pub async fn oid_to_id(&mut self, oid: i64) -> anyhow::Result<String> {
        let id = sqlx::query_scalar("SELECT scan_id from scans WHERE id = ?")
            .bind(oid)
            .fetch_one(&mut *self.conn)
            .await?;
        Ok(id)
    }

    pub(super) async fn insert_generic_scan(
        &mut self,
        client_id: &str,
        scan: &models::Scan,
    ) -> anyhow::Result<i64> {
        let scan_oid = query("INSERT INTO scans (scan_id, client_id, auth_data) VALUES (?, ?, ?)")
            .bind(&scan.scan_id)
            .bind(client_id)
            .bind(self.encrypt(&scan.target.credentials).await?)
            .execute(&mut *self.conn)
            .await?
            .last_insert_rowid();

        let mut scan_preferences = scan.scan_preferences.clone();
        if scan.target.reverse_lookup_unify.unwrap_or_default() {
            scan_preferences.push(models::ScanPreference {
                id: "target_reverse_lookup_unify".to_string(),
                value: "true".to_string(),
            });
        }

        if scan.target.reverse_lookup_only.unwrap_or_default() {
            scan_preferences.push(models::ScanPreference {
                id: "target_reverse_lookup_only".to_string(),
                value: "true".to_string(),
            });
        }

        insert_values_chunked(
            &mut *self.conn,
            "INSERT INTO preferences (id, key, value)",
            |mut b, pref| {
                b.push_bind(scan_oid)
                    .push_bind(&pref.id)
                    .push_bind(&pref.value);
            },
            &scan_preferences,
            3,
        )
        .await?;

        Ok(scan_oid)
    }

    pub async fn insert_scan(
        &mut self,
        client_id: &str,
        scan: &models::Scan,
    ) -> anyhow::Result<i64> {
        let scan_oid = self.insert_generic_scan(client_id, scan).await?;

        if !scan.vts.is_empty() {
            insert_values_chunked(
                &mut *self.conn,
                "INSERT OR REPLACE INTO vts (id, vt)",
                |mut b, vt| {
                    b.push_bind(scan_oid).push_bind(&vt.oid);
                },
                &scan.vts,
                2,
            )
            .await?;

            let vt_params = scan
                .vts
                .iter()
                .flat_map(|x| x.parameters.iter().map(move |p| (&x.oid, p.id, &p.value)))
                .collect::<Vec<_>>();

            insert_values_chunked(
                &mut *self.conn,
                "INSERT INTO vt_parameters (id, vt, param_id, param_value)",
                |mut b, (oid, param_id, param_value)| {
                    b.push_bind(scan_oid)
                        .push_bind(oid)
                        .push_bind(*param_id as i64)
                        .push_bind(param_value);
                },
                &vt_params,
                4,
            )
            .await?;
        }

        insert_values_chunked(
            &mut *self.conn,
            "INSERT INTO hosts (id, host)",
            |mut b, host| {
                b.push_bind(scan_oid).push_bind(host);
            },
            &scan.target.hosts,
            2,
        )
        .await?;
        insert_values_chunked(
            &mut *self.conn,
            "INSERT INTO resolved_hosts (id, original_host, resolved_host, kind, scan_status)",
            |mut b, host| {
                //TODO: check host if ip v4, v6, dns or oci ... for now it doesn't matter.

                b.push_bind(scan_oid)
                    .push_bind(host.clone())
                    .push_bind(host)
                    .push_bind("dns")
                    .push_bind("excluded");
            },
            &scan.target.excluded_hosts,
            5,
        )
        .await?;

        let ports = scan
            .target
            .ports
            .iter()
            .map(|x| (x, false))
            .chain(scan.target.alive_test_ports.iter().map(|x| (x, true)))
            .flat_map(|(port, alive)| {
                port.range
                    .iter()
                    .map(move |r| (port.protocol.as_ref(), r, alive))
            })
            .collect::<Vec<_>>();

        insert_values_chunked(
            &mut *self.conn,
            "INSERT INTO ports (id, protocol, start, end, alive)",
            |mut b, (protocol, range, alive)| {
                b.push_bind(scan_oid)
                    .push_bind(match protocol {
                        None => "udp_tcp",
                        Some(x) => x.as_ref(),
                    })
                    .push_bind(range.start as i64)
                    .push_bind(range.end.map(|x| x as i64))
                    .push_bind(alive);
            },
            &ports,
            5,
        )
        .await?;

        insert_values_chunked(
            &mut *self.conn,
            "INSERT INTO alive_methods (id, method)",
            |mut b, method| {
                b.push_bind(scan_oid).push_bind(method.as_ref());
            },
            &scan.target.alive_test_methods,
            2,
        )
        .await?;
        Ok(scan_oid)
    }

    pub async fn get_scan(&mut self, id: ScanIdentifier) -> anyhow::Result<models::Scan> {
        fn rows_to_ports(ports: Vec<SqliteRow>) -> Vec<models::Port> {
            let mut tcp = Vec::with_capacity(ports.len());
            let mut udp = Vec::with_capacity(ports.len());
            let mut tcp_udp = Vec::with_capacity(ports.len());
            for row in ports {
                let protocol: String = row.get("protocol");
                let range = models::PortRange {
                    start: row.get::<i64, _>("start") as usize,
                    end: row.get::<Option<i64>, _>("end").map(|x| x as usize),
                };

                match &protocol as &str {
                    "udp" => udp.push(range),
                    "tcp" => tcp.push(range),
                    _ => tcp_udp.push(range),
                }
            }

            vec![
                models::Port {
                    protocol: Some(models::Protocol::TCP),
                    range: tcp,
                },
                models::Port {
                    protocol: Some(models::Protocol::UDP),
                    range: udp,
                },
                models::Port {
                    protocol: None,
                    range: tcp_udp,
                },
            ]
        }

        let scan_oid = self.id_to_oid(id).await?;
        let scan_row = sqlx::query(
            "SELECT id, scan_id, created_at, start_time, end_time, auth_data FROM scans WHERE id = ?"
            )
            .bind(scan_oid)
            .fetch_one(&mut *self.conn)
            .await?;
        let scan_oid: i64 = scan_row.get::<i64, _>("id");

        let preferences: Vec<models::ScanPreference> =
            sqlx::query_as("SELECT key, value FROM preferences WHERE id = ?")
                .bind(scan_oid)
                .fetch_all(&mut *self.conn)
                .await?;

        let ports = query("SELECT protocol, start, end FROM ports WHERE id = ? AND alive = 0")
            .bind(scan_oid)
            .fetch_all(&mut *self.conn)
            .await?;
        let ports = rows_to_ports(ports);
        let alive_test_ports =
            query("SELECT protocol, start, end FROM ports WHERE id = ? AND alive = 1")
                .bind(scan_oid)
                .fetch_all(&mut *self.conn)
                .await?;

        let alive_test_ports = rows_to_ports(alive_test_ports);

        let reverse_lookup_unify = preferences
            .iter()
            .any(|x| &x.id == "target_reverse_lookup_unify" && x.value.parse().unwrap_or_default());
        let reverse_lookup_only = preferences
            .iter()
            .any(|x| &x.id == "target_reverse_lookup_only" && x.value.parse().unwrap_or_default());

        let hosts: Vec<String> = query_scalar("SELECT host FROM hosts WHERE id = ?")
            .bind(scan_oid)
            .fetch_all(&mut *self.conn)
            .await?;

        let vts: Vec<(String, Json<Vec<Parameter>>)> = sqlx::query_as(
            r#"
            SELECT v.vt,
                   json_group_array(
                       json_object('id', p.param_id, 'value', p.param_value)
                       ORDER BY p.param_id
                   ) FILTER (WHERE p.param_id IS NOT NULL) AS parameters
            FROM vts v
            LEFT JOIN vt_parameters p ON p.id = v.id AND p.vt = v.vt
            WHERE v.id = ?
            GROUP BY v.vt
            ORDER BY v.vt
            "#,
        )
        .bind(scan_oid)
        .fetch_all(&mut *self.conn)
        .await?;
        let vts = vts
            .into_iter()
            .map(|(oid, Json(parameters))| models::VT { oid, parameters })
            .collect::<Vec<_>>();

        // TODO: why not keep it as an integer in the database?
        let alive_methods: Vec<String> =
            query_scalar("SELECT method FROM alive_methods WHERE id = ?")
                .bind(scan_oid)
                .fetch_all(&mut *self.conn)
                .await?;
        let alive_test_methods = alive_methods
            .iter()
            .map(|x| AliveTestMethods::from(x as &str))
            .collect::<Vec<_>>();
        let excluded_hosts = query_scalar("SELECT original_host FROM resolved_hosts WHERE id = ?")
            .bind(scan_oid)
            .fetch_all(&mut *self.conn)
            .await?;
        let scan_id = scan_row.get::<String, _>("scan_id");
        let auth_data = scan_row.get::<String, _>("auth_data");
        let credentials: Vec<models::Credential> = self.decrypt(&auth_data).await?;
        let scan = models::Scan {
            scan_id,
            target: models::Target {
                hosts,
                ports,
                excluded_hosts,
                credentials,
                alive_test_ports,
                alive_test_methods,
                reverse_lookup_unify: if reverse_lookup_unify {
                    Some(true)
                } else {
                    None
                },
                reverse_lookup_only: if reverse_lookup_only {
                    Some(true)
                } else {
                    None
                },
            },
            scan_preferences: preferences,
            vts,
        };
        Ok(scan)
    }

    pub async fn delete_scan(&mut self, oid: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM scans WHERE id = ?")
            .bind(oid)
            .execute(&mut *self.conn)
            .await?;
        Ok(())
    }

    pub async fn postpone_scan(&mut self, id: i64) -> anyhow::Result<bool> {
        let affected = sqlx::query(
            "UPDATE scans SET status = 'requested', start_time = NULL WHERE id = ? AND status = 'running'",
        )
        .bind(id)
        .execute(&mut *self.conn)
        .await?
        .rows_affected();

        tracing::debug!(affected, id, "Scan postponed");
        Ok(affected > 0)
    }

    pub async fn change_scan_phase(
        &mut self,
        id: i64,
        from: &str,
        to: &str,
    ) -> anyhow::Result<bool> {
        let affected = sqlx::query("UPDATE scans SET status = ? WHERE status = ? AND id = ?")
            .bind(to)
            .bind(from)
            .bind(id)
            .execute(&mut *self.conn)
            .await?
            .rows_affected();

        tracing::debug!(affected, from, to, id, "Scan status change");

        Ok(affected > 0)
    }

    pub async fn change_scan_phase_all(&mut self, from: &str, to: &str) -> anyhow::Result<usize> {
        let affected = sqlx::query("UPDATE scans SET status = ? WHERE status = ?")
            .bind(to)
            .bind(from)
            .execute(&mut *self.conn)
            .await?
            .rows_affected();

        tracing::debug!(affected, from, to, "Scans status change");

        Ok(affected as usize)
    }

    pub async fn get_scans_in_state(
        &mut self,
        state: &str,
        limit: Option<i64>,
    ) -> anyhow::Result<Vec<i64>> {
        let scan_ids: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM scans WHERE status = ? LIMIT ?")
                .bind(state)
                .bind(limit.unwrap_or(-1))
                .fetch_all(&mut *self.conn)
                .await?;

        Ok(scan_ids)
    }

    pub async fn scan_get_status(&mut self, oid: i64) -> anyhow::Result<models::Status> {
        let status_row = sqlx::query(r#"
            SELECT created_at, start_time, end_time, host_dead, host_alive, host_queued, host_excluded, host_all, status
            FROM scans
            WHERE id = ?
            "#)
            .bind(oid)
            .fetch_one(&mut *self.conn)
            .await?;

        let host_scanning_rows = sqlx::query_as(
            r#"
                SELECT host_ip, progress
                FROM host_scanning
                WHERE id = ?
                "#,
        )
        .bind(oid)
        .fetch_all(&mut *self.conn)
        .await?;

        let result = row_to_models_status(status_row, host_scanning_rows);
        Ok(result)
    }

    pub async fn scan_update_status(
        &mut self,
        id: i64,
        status: &models::Status,
    ) -> anyhow::Result<()> {
        let host_info = status.host_info.clone().unwrap_or_default();
        sqlx::query(
            r#"
            UPDATE scans SET
                start_time    = COALESCE(?, start_time),
                end_time      = COALESCE(?, end_time),
                host_dead     = COALESCE(NULLIF(?, 0), host_dead),
                host_alive    = COALESCE(NULLIF(?, 0), host_alive),
                host_queued   = ?,
                host_excluded = COALESCE(NULLIF(?, 0), host_excluded),
                host_all      = COALESCE(NULLIF(?, 0), host_all),
                status        = COALESCE(NULLIF(NULLIF(?, 'stored'), 'requested'), status)
            WHERE id = ?
            "#,
        )
        .bind(status.start_time.map(|x| x as i64))
        .bind(status.end_time.map(|x| x as i64))
        .bind(host_info.dead as i64)
        .bind(host_info.alive as i64)
        .bind(host_info.queued as i64)
        .bind(host_info.excluded as i64)
        .bind(host_info.all as i64)
        .bind(status.status.as_ref())
        .bind(id)
        .execute(&mut *self.conn)
        .await?;

        sqlx::query("DELETE from host_scanning WHERE id = ?")
            .bind(id)
            .execute(&mut *self.conn)
            .await?;

        if let Some(scanning) = host_info.scanning.as_ref().filter(|s| !s.is_empty()) {
            sqlx::query(
                r#"
                INSERT INTO host_scanning (id, host_ip, progress)
                SELECT ?, key, value FROM json_each(?)
                "#,
            )
            .bind(id)
            .bind(serde_json::to_string(scanning)?)
            .execute(&mut *self.conn)
            .await?;
        }

        Ok(())
    }

    pub async fn count_scans_in_state(&mut self, state: &str) -> anyhow::Result<usize> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT count(id) FROM scans WHERE status = ?")
                .bind(state)
                .fetch_one(&mut *self.conn)
                .await? as usize,
        )
    }
}

impl From<crypt::ParseError> for DAOError {
    fn from(value: crypt::ParseError) -> Self {
        tracing::warn!(%value, "Unable to handle encryption on credentials.");
        Self::Corrupt
    }
}

impl From<serde_json::Error> for DAOError {
    fn from(value: serde_json::Error) -> Self {
        tracing::warn!(%value, "Invalid json stored.");
        Self::Corrupt
    }
}
