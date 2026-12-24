use axum::body::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use serde_json::Value;

use crate::config::GrantRule;

pub const MAX_MCP_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum McpDecision {
    Allow {
        bytes: Bytes,
    },
    TooLarge,
    Deny {
        reason: String,
        disallowed_tools: Vec<String>,
        requested_tools: Vec<String>,
    },
}

/// Checks an MCP POST body against the matching grant rules when all matching
/// rules constrain `mcp_tools`. Buffers up to 1 MiB and returns the exact
/// bytes on allow so the caller can forward them unchanged.
pub async fn inspect_post_body(body: Body, matching_rules: &[&GrantRule]) -> McpDecision {
    let collected = match Limited::new(body, MAX_MCP_BODY_BYTES).collect().await {
        Ok(c) => c,
        Err(_) => return McpDecision::TooLarge,
    };
    let bytes = collected.to_bytes();
    match check_json_bytes(&bytes, matching_rules) {
        Ok(()) => McpDecision::Allow { bytes },
        Err((reason, disallowed_tools, requested_tools)) => McpDecision::Deny {
            reason,
            disallowed_tools,
            requested_tools,
        },
    }
}

pub fn check_json_bytes(
    bytes: &[u8],
    matching_rules: &[&GrantRule],
) -> Result<(), (String, Vec<String>, Vec<String>)> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        (
            "MCP request body must be valid JSON".to_string(),
            vec![],
            vec![],
        )
    })?;

    let messages: Vec<&Value> = match &value {
        Value::Object(_) => vec![&value],
        Value::Array(items) => {
            if items.is_empty() {
                return Err(("empty JSON-RPC batch is not allowed".into(), vec![], vec![]));
            }
            items.iter().collect()
        }
        _ => {
            return Err((
                "MCP request body must be a JSON-RPC object or batch".into(),
                vec![],
                vec![],
            ));
        }
    };

    let mut requested_tools: Vec<String> = Vec::new();
    let mut disallowed_tools: Vec<String> = Vec::new();
    let mut disallowed_methods: Vec<String> = Vec::new();

    for msg in messages {
        let Some(obj) = msg.as_object() else {
            return Err((
                "JSON-RPC batch entries must be objects".into(),
                vec![],
                vec![],
            ));
        };
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Err((
                "JSON-RPC message missing string method".into(),
                vec![],
                vec![],
            ));
        };

        if method == "initialize"
            || method == "ping"
            || method == "tools/list"
            || method.starts_with("notifications/")
        {
            continue;
        }

        if method == "tools/call" {
            let Some(tool_name) = obj
                .get("params")
                .and_then(Value::as_object)
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
            else {
                return Err((
                    "tools/call missing string params.name".into(),
                    vec![],
                    vec![],
                ));
            };
            if !requested_tools.iter().any(|t| t == tool_name) {
                requested_tools.push(tool_name.to_string());
            }
            let allowed = matching_rules.iter().any(|r| r.mcp_tool_allowed(tool_name));
            if !allowed && !disallowed_tools.iter().any(|t| t == tool_name) {
                disallowed_tools.push(tool_name.to_string());
            }
        } else if !disallowed_methods.iter().any(|m| m == method) {
            disallowed_methods.push(method.to_string());
        }
    }

    if !disallowed_methods.is_empty() {
        return Err((
            format!("MCP method not allowed: {}", disallowed_methods.join(", ")),
            disallowed_tools,
            requested_tools,
        ));
    }
    if !disallowed_tools.is_empty() {
        return Err((
            format!("MCP tool not allowed: {}", disallowed_tools.join(", ")),
            disallowed_tools,
            requested_tools,
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_rule() -> GrantRule {
        GrantRule {
            host: "mcp.example.com".into(),
            methods: vec!["GET".into(), "POST".into(), "DELETE".into()],
            paths: vec!["/mcp".into()],
            path_suffixes: vec![],
            mcp_tools: Some(vec!["jira-get-*".into(), "confluence-search-*".into()]),
            graphql: None,
        }
    }

    #[test]
    fn allows_initialize_ping_notifications_and_tools_list() {
        let rule = read_rule();
        for method in [
            "initialize",
            "ping",
            "tools/list",
            "notifications/initialized",
        ] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
            assert!(check_json_bytes(body.as_bytes(), &[&rule]).is_ok());
        }
    }

    #[test]
    fn allows_matching_tool_and_denies_other_tool() {
        let rule = read_rule();
        let ok = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jira-get-issue","arguments":{}}}"#;
        assert!(check_json_bytes(ok, &[&rule]).is_ok());

        let bad = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"orders-get-data","arguments":{}}}"#;
        let (_, disallowed, requested) = check_json_bytes(bad, &[&rule]).unwrap_err();
        assert_eq!(disallowed, vec!["orders-get-data"]);
        assert_eq!(requested, vec!["orders-get-data"]);
    }

    #[test]
    fn batch_with_one_disallowed_call_refuses_whole_batch() {
        let rule = read_rule();
        let batch = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jira-get-issue"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"jira-delete-issue"}}
        ]"#;
        let (_, disallowed, requested) = check_json_bytes(batch, &[&rule]).unwrap_err();
        assert_eq!(disallowed, vec!["jira-delete-issue"]);
        assert_eq!(requested, vec!["jira-get-issue", "jira-delete-issue"]);
    }

    #[test]
    fn batch_with_all_allowed_calls_passes() {
        let rule = read_rule();
        let batch = br#"[
            {"jsonrpc":"2.0","id":1,"method":"initialize"},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"jira-get-issue"}},
            {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"confluence-search-pages"}}
        ]"#;
        assert!(check_json_bytes(batch, &[&rule]).is_ok());
    }

    #[test]
    fn rejects_non_json_and_unallowed_methods() {
        let rule = read_rule();
        assert!(check_json_bytes(b"not json at all", &[&rule]).is_err());
        let other = br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}}"#;
        assert!(check_json_bytes(other, &[&rule]).is_err());
    }

    #[tokio::test]
    async fn enforces_body_size_limit() {
        let rule = read_rule();
        let big = vec![b'a'; MAX_MCP_BODY_BYTES + 1];
        let decision = inspect_post_body(Body::from(big), &[&rule]).await;
        assert_eq!(decision, McpDecision::TooLarge);
    }
}
