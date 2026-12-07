//! Streamed API and HTTP response types.
use std::pin::Pin;

use axum_streams::{StreamBodyAs, StreamBodyAsOptions};
use futures::{Stream, StreamExt, future, stream};

use crate::api::error::ApiError;

/// An async stream of Results used by the database.
pub type StreamResult<T, E> = Pin<Box<dyn Stream<Item = Result<T, E>> + Send>>;

const JSON_CHUNK_SIZE: usize = 16 * 1024;

// Turns a stream of results into a streamed JSON array response.
//
// The first item is awaited before the response is created: database streams are lazy, so
// acquiring a pool connection and starting the query only happen on the first poll and their
// errors arrive as the first item. Returning those as `Err` keeps them an error response
// instead of a 200 with an empty array.
pub async fn into_json_stream<T>(
    mut inner: StreamResult<T, ApiError>,
) -> Result<StreamBodyAs<'static>, ApiError>
where
    T: serde::Serialize + Send + 'static,
{
    let first = inner.next().await.transpose().inspect_err(|error| {
        tracing::error!(%error, "stream setup error");
    })?;
    let items = stream::iter(first.map(Ok))
        .chain(inner)
        .filter_map(|item| {
            future::ready(
                item.inspect_err(|error| tracing::error!(%error, "stream item error"))
                    .ok(),
            )
        })
        .filter_map(|item| {
            future::ready(
                serde_json::value::to_raw_value(&item)
                    .inspect_err(|error| tracing::warn!(%error, "Unable to serialize mid-stream"))
                    .ok(),
            )
        });

    Ok(StreamBodyAsOptions::new()
        .buffering_bytes(JSON_CHUNK_SIZE)
        .json_array(items))
}
