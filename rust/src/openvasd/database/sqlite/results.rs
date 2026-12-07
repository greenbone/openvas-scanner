use std::ops::DerefMut;

use futures::StreamExt;
use scannerlib::models;
use sqlx::{Row, SqliteConnection, sqlite::SqliteRow};

use crate::{
    api::{error::ApiError, stream::StreamResult},
    database::sqlite::insert_values_chunked,
};

macro_rules! select_results {
    ($clause:literal) => {
        concat!(
            "SELECT id, type, ip_address, hostname, oid, port, protocol, message, ",
            "detail_name, detail_value, source_type, source_name, source_description ",
            "FROM results ",
            $clause
        )
    };
}

impl super::SqliteDatabase {
    pub fn get_results(
        &self,
        oid: i64,
        from: Option<usize>,
        to: Option<usize>,
    ) -> StreamResult<models::Result, ApiError> {
        let query = sqlx::query(select_results!(
            "WHERE scan_id = ?1 AND (?2 IS NULL OR id >= ?2) AND (?3 IS NULL OR id <= ?3) ORDER BY id"
        ))
        .bind(oid)
        .bind(from.map(|x| x as i64))
        .bind(to.map(|x| x as i64));
        let stream = sqlx::Executor::fetch(self.pool(), query).map(|row| {
            row.map(row_to_result)
                .map_err(|e| ApiError::Database(e.into()))
        });
        Box::pin(stream)
    }
}

impl<'a, C> super::Session<'a, C>
where
    C: DerefMut<Target = SqliteConnection> + Send,
{
    pub async fn get_result(
        &mut self,
        oid: i64,
        result_id: usize,
    ) -> anyhow::Result<models::Result> {
        let row = sqlx::query(select_results!("WHERE scan_id = ? AND id = ?"))
            .bind(oid)
            .bind(result_id as i64)
            .fetch_one(&mut *self.conn)
            .await?;
        Ok(row_to_result(row))
    }

    pub async fn insert_results(
        &mut self,
        oid: i64,
        results: Vec<models::Result>,
    ) -> anyhow::Result<()> {
        if results.is_empty() {
            return Ok(());
        }

        let base_id = sqlx::query_scalar("SELECT COUNT(*) FROM results WHERE scan_id = ? ")
            .bind(oid)
            .fetch_optional(&mut *self.conn)
            .await?
            .unwrap_or(0);

        tracing::trace!(id = oid, base_id, "Results.");
        let results = results
            .into_iter()
            .enumerate()
            .map(|(idx, result)| (base_id + idx as i64, result))
            .collect::<Vec<(i64, models::Result)>>();

        insert_values_chunked(
            &mut *self.conn,
            r#"
            INSERT INTO results (
                scan_id,
                id,
                type,
                ip_address,
                hostname,
                oid,
                port,
                protocol,
                message,
                detail_name,
                detail_value,
                source_type,
                source_name,
                source_description
            )
            "#,
            |mut b, (result_id, result)| {
                let detail = result.detail.clone().unwrap_or_default();
                b.push_bind(oid)
                    .push_bind(*result_id)
                    .push_bind(result.r_type.to_string())
                    .push_bind(result.ip_address.clone().unwrap_or_default())
                    .push_bind(result.hostname.clone().unwrap_or_default())
                    .push_bind(result.oid.clone().unwrap_or_default())
                    .push_bind(result.port.unwrap_or_default())
                    .push_bind(result.protocol.map(|x| x.to_string()).unwrap_or_default())
                    .push_bind(result.message.clone().unwrap_or_default())
                    .push_bind(detail.name)
                    .push_bind(detail.value)
                    .push_bind(detail.source.s_type)
                    .push_bind(detail.source.name)
                    .push_bind(detail.source.description);
            },
            &results,
            14,
        )
        .await?;

        Ok(())
    }
}

fn row_to_result(row: SqliteRow) -> models::Result {
    let detail = match (
        row.try_get::<Option<String>, _>("detail_name")
            .unwrap_or(None),
        row.try_get::<Option<String>, _>("detail_value")
            .unwrap_or(None),
        row.try_get::<Option<String>, _>("source_type")
            .unwrap_or(None),
        row.try_get::<Option<String>, _>("source_name")
            .unwrap_or(None),
        row.try_get::<Option<String>, _>("source_description")
            .unwrap_or(None),
    ) {
        (Some(name), Some(value), Some(s_type), Some(name_src), Some(description)) => {
            Some(models::Detail {
                name,
                value,
                source: models::Source {
                    s_type,
                    name: name_src,
                    description,
                },
            })
        }
        _ => None,
    };
    let r_type = row
        .get::<String, _>("type")
        .parse::<models::ResultType>()
        .unwrap_or_default();

    models::Result {
        id: row.get::<i64, _>("id") as usize,
        r_type,
        ip_address: row
            .try_get::<Option<String>, _>("ip_address")
            .unwrap_or(None),
        hostname: row.try_get::<Option<String>, _>("hostname").unwrap_or(None),
        oid: row.try_get::<Option<String>, _>("oid").unwrap_or(None),
        port: row.try_get::<Option<u16>, _>("port").unwrap_or(None),
        protocol: row
            .try_get::<Option<String>, _>("protocol")
            .unwrap_or(None)
            .and_then(|s| s.parse::<models::Protocol>().ok()),
        message: row.try_get::<Option<String>, _>("message").unwrap_or(None),
        detail,
    }
}
