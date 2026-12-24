//! Body check for grant rules with `graphql = "read"`.

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use serde_json::Value;

const MAX_BODY_BYTES: usize = 1024 * 1024;

pub enum GraphqlDecision {
    /// The decoded body, encoded again. Forward these bytes, not the original.
    Allow {
        bytes: Bytes,
    },
    Deny {
        status: StatusCode,
        reason: String,
    },
}

fn deny(status: StatusCode, reason: &str) -> GraphqlDecision {
    GraphqlDecision::Deny {
        status,
        reason: reason.to_string(),
    }
}

pub async fn inspect_read_body(body: Body, url_query: Option<&str>) -> GraphqlDecision {
    // The server might take `query` from the URL instead of the checked body.
    if url_query.is_some_and(|q| !q.is_empty()) {
        return deny(
            StatusCode::FORBIDDEN,
            "a read-only GraphQL request must not have URL parameters",
        );
    }
    let bytes = match Limited::new(body, MAX_BODY_BYTES).collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) if e.is::<LengthLimitError>() => {
            return deny(
                StatusCode::PAYLOAD_TOO_LARGE,
                "GraphQL request body exceeds the 1 MiB limit for read-only sessions",
            )
        }
        Err(_) => return deny(StatusCode::BAD_REQUEST, "could not read the request body"),
    };
    match check(&bytes) {
        Ok(bytes) => GraphqlDecision::Allow { bytes },
        Err(reason) => deny(StatusCode::FORBIDDEN, reason),
    }
}

/// Every GraphQL write contains the word `mutation`, so no parser is needed.
fn check(bytes: &[u8]) -> Result<Bytes, &'static str> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| "GraphQL request body must be uncompressed, valid JSON")?;
    let query = value
        .as_object()
        .ok_or("GraphQL request body must be a single JSON object")?
        .get("query")
        .and_then(Value::as_str)
        .ok_or("GraphQL request body must have a text query")?;
    if query.contains("mutation") {
        return Err("this session is read-only, and the GraphQL query contains \"mutation\"");
    }
    serde_json::to_vec(&value)
        .map(Bytes::from)
        .map_err(|_| "could not encode the GraphQL request body")
}

/// Makes the headers describe the re-encoded body, so that the server parses
/// it as the JSON that was checked.
pub fn set_body_headers(headers: &mut HeaderMap) {
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::CONTENT_ENCODING);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
}
