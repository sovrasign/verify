use std::io::{BufRead, Write};

use anyhow::Result;
use serde_json::{json, Value};
use signpdf_core::{verify, TrustStore};

pub fn serve(mut input: impl BufRead, mut output: impl Write, trust: &TrustStore) -> Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let response = match serde_json::from_slice::<Value>(&line) {
            Ok(request) => handle(&request, trust)?,
            Err(_) => Some(error(Value::Null, -32700, "parse_error")),
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut output, &response)?;
            writeln!(output)?;
            output.flush()?;
        }
    }
    Ok(())
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn handle(request: &Value, trust: &TrustStore) -> Result<Option<Value>> {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return Ok(Some(error(Value::Null, -32600, "invalid_request")));
    };
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || !(id.is_null() || id.is_string() || id.is_number())
    {
        return Ok(Some(error(Value::Null, -32600, "invalid_request")));
    }
    if request.get("id").is_none() {
        return Ok(None);
    }
    let params = &request["params"];
    if request.get("params").is_some() && !params.is_object() {
        return Ok(Some(error(id, -32602, "invalid_params")));
    }
    let result = match method {
        "initialize" => {
            let Some(version) = params["protocolVersion"].as_str() else {
                return Ok(Some(error(id, -32602, "invalid_params")));
            };
            let version = match version {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => version,
                _ => "2025-06-18",
            };
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "signpdf", "version": env!("CARGO_PKG_VERSION")}
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": [{
            "name": "verify_document",
            "description": "Check a signed PDF on this computer: whether it changed after it was signed, who signed it and when. The file is read locally and nothing is uploaded.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {
                    "type": "string",
                    "description": "Full path of the PDF file on this computer."
                }},
                "required": ["path"]
            }
        }]}),
        "tools/call" => {
            let Some(name) = params["name"].as_str() else {
                return Ok(Some(error(id, -32602, "invalid_params")));
            };
            if name != "verify_document" {
                return Ok(Some(error(id, -32602, "Unknown tool.")));
            }
            let Some(path) = params["arguments"].get("path").and_then(Value::as_str) else {
                return Ok(Some(error(id, -32602, "The path argument is missing.")));
            };
            match std::fs::read(path) {
                Err(e) => tool_result(format!("The file could not be read: {e}"), true),
                Ok(bytes) => match verify(&bytes, trust) {
                    Ok(report) => tool_result(serde_json::to_string_pretty(&report)?, false),
                    Err(e) => tool_result(format!("This file could not be checked: {e}"), true),
                },
            }
        }
        _ => return Ok(Some(error(id, -32601, "method_not_found"))),
    };
    Ok(Some(json!({"jsonrpc": "2.0", "id": id, "result": result})))
}

fn tool_result(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "signpdf-mcp-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn session(lines: &[Value], trust: &TrustStore) -> Vec<Value> {
        let input = lines.iter().map(|v| format!("{v}\n")).collect::<String>();
        raw_session(&input, trust)
    }

    fn raw_session(input: impl AsRef<[u8]>, trust: &TrustStore) -> Vec<Value> {
        let mut output = Vec::new();
        serve(input.as_ref(), &mut output, trust).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.is_empty() || output.ends_with('\n'));
        output
            .lines()
            .map(|line| {
                let response: Value = serde_json::from_str(line).unwrap();
                assert!(response.is_object());
                assert_eq!(response["jsonrpc"], "2.0");
                response
            })
            .collect()
    }

    fn call(id: Value, path: &Path) -> Value {
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "verify_document", "arguments": {"path": path}}
        })
    }

    fn signed_pdf() -> Vec<u8> {
        use crate::{
            consumer_policy, dev_sign_request, mint_dev_identity, KeyPair, Policy, PrepareRequest,
            SignerSpec, DEV_AUDIENCE, DEV_ISSUER,
        };
        use signpdf_core::{container, crypto::sha256_hex, prepare, sign_with};

        let pdf = container::make_sample_pdf("MCP verification test");
        let key = KeyPair::generate();
        let identity =
            mint_dev_identity(&key, &sha256_hex(&pdf), "alice@example.com", false).unwrap();
        let prepared = prepare(
            &pdf,
            &PrepareRequest {
                opening: None,
                test: false,
                empty_optional_dates: false,
                unicode_text: false,
                title: "MCP test".into(),
                signers: vec![SignerSpec {
                    id: "s1".into(),
                    name: "Alice".into(),
                    handle: "alice@example.com".into(),
                    role: String::new(),
                    order: 1,
                    action: Default::default(),
                    identity_policy: consumer_policy("alice@example.com"),
                }],
                fields: vec![],
                policy: Policy::default(),
                id_token: identity.id_token,
                idp_jwk: identity.idp_jwk,
                audience: DEV_AUDIENCE.into(),
                allowed_issuers: vec![DEV_ISSUER.into()],
                service_link: None,
                documents: Vec::new(),
                verify_at: None,
                stamp: None,
            },
            &key,
        )
        .unwrap();
        let key = KeyPair::generate();
        let identity =
            mint_dev_identity(&key, &sha256_hex(&prepared), "alice@example.com", false).unwrap();
        sign_with(&prepared, &key, &dev_sign_request(identity), None).unwrap()
    }

    #[test]
    fn full_session_and_version_negotiation() {
        let dir = TestDir::new();
        let bytes = signed_pdf();
        let path = dir.write("signed.pdf", &bytes);
        let trust = TrustStore::insecure_dev();
        let report = verify(&bytes, &trust).unwrap();
        assert!(report.valid);

        for (version, negotiated) in [
            ("2024-11-05", "2024-11-05"),
            ("2025-03-26", "2025-03-26"),
            ("2025-06-18", "2025-06-18"),
            ("unknown", "2025-06-18"),
        ] {
            let responses = session(
                &[
                    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": version, "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1"}}}),
                    json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                    call(json!("verify"), &path),
                    json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
                ],
                &trust,
            );
            assert_eq!(responses.len(), 4);
            assert_eq!(responses[0]["id"], 1);
            assert_eq!(
                responses[0]["result"],
                json!({"protocolVersion": negotiated, "capabilities": {"tools": {}},
                    "serverInfo": {"name": "signpdf", "version": env!("CARGO_PKG_VERSION")}})
            );
            assert_eq!(
                responses[1]["result"],
                json!({"tools": [{
                    "name": "verify_document",
                    "description": "Check a signed PDF on this computer: whether it changed after it was signed, who signed it and when. The file is read locally and nothing is uploaded.",
                    "inputSchema": {"type": "object", "properties": {"path": {
                        "type": "string", "description": "Full path of the PDF file on this computer."
                    }}, "required": ["path"]}
                }]})
            );
            assert_eq!(responses[2]["id"], "verify");
            assert_eq!(
                responses[2]["result"],
                tool_result(serde_json::to_string_pretty(&report).unwrap(), false)
            );
            assert_eq!(responses[3]["result"], json!({}));
            assert!(responses[3]["id"].is_null());
        }
    }

    #[test]
    fn tampered_pdf_returns_a_report_not_a_tool_error() {
        let dir = TestDir::new();
        let mut bytes = signed_pdf();
        let position = bytes
            .windows(b"MCP verification test".len())
            .position(|w| w == b"MCP verification test")
            .unwrap();
        bytes[position] = b'X';
        let trust = TrustStore::insecure_dev();
        let report = verify(&bytes, &trust).unwrap();
        assert!(!report.integrity_ok);
        let path = dir.write("tampered.pdf", &bytes);
        let responses = session(&[call(json!(1), &path)], &trust);
        assert_eq!(
            responses[0]["result"],
            tool_result(serde_json::to_string_pretty(&report).unwrap(), false)
        );
    }

    #[test]
    fn file_and_engine_errors() {
        let dir = TestDir::new();
        let missing = dir.0.join("missing.pdf");
        let bytes = b"not a PDF";
        let non_pdf = dir.write("non-pdf", bytes);
        let trust = TrustStore::empty();
        let responses = session(
            &[call(json!(1), &missing), call(json!(2), &non_pdf)],
            &trust,
        );
        assert_eq!(
            responses[0]["result"],
            tool_result(
                format!(
                    "The file could not be read: {}",
                    std::fs::read(missing).unwrap_err()
                ),
                true
            )
        );
        assert_eq!(
            responses[1]["result"],
            tool_result(
                format!(
                    "This file could not be checked: {}",
                    verify(bytes, &trust).unwrap_err()
                ),
                true
            )
        );
    }

    #[test]
    fn protocol_errors_keep_serving_and_notifications_get_no_reply() {
        let mut lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "unknown"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "verify_document", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "unknown"}}),
        ];
        for path in [Value::Null, json!(42), json!([]), json!({}), json!(false)] {
            lines.push(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "verify_document", "arguments": {"path": path}}}));
        }
        lines.extend([
            json!({"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": []}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "method": "unknown"}),
            json!({"jsonrpc": "2.0", "method": "tools/call", "params": {}}),
            json!({"jsonrpc": "2.0", "id": "last", "method": "ping"}),
        ]);
        let input = format!(
            "garbage\n{}\n",
            lines
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        );
        let responses = raw_session(&input, &TrustStore::empty());
        assert_eq!(responses.len(), 12);
        assert_eq!(responses[0], error(Value::Null, -32700, "parse_error"));
        assert_eq!(responses[1], error(json!(1), -32601, "method_not_found"));
        assert_eq!(
            responses[2],
            error(json!(2), -32602, "The path argument is missing.")
        );
        assert_eq!(responses[3], error(json!(3), -32602, "Unknown tool."));
        for response in &responses[4..9] {
            assert_eq!(
                *response,
                error(json!(4), -32602, "The path argument is missing.")
            );
        }
        assert_eq!(responses[9], error(json!(5), -32602, "invalid_params"));
        assert_eq!(responses[10], error(json!(6), -32602, "invalid_params"));
        assert_eq!(responses[11]["id"], "last");
        assert_eq!(responses[11]["result"], json!({}));
    }

    #[test]
    fn invalid_requests_are_rejected() {
        for request in [
            json!([]),
            json!(null),
            json!({"jsonrpc": "2.0", "id": 1}),
            json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": {}, "method": "ping"}),
        ] {
            assert_eq!(
                session(&[request], &TrustStore::empty()),
                vec![error(Value::Null, -32600, "invalid_request")]
            );
        }
    }

    #[test]
    fn invalid_utf8_keeps_serving() {
        let responses = raw_session(
            b"\xff\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
            &TrustStore::empty(),
        );
        assert_eq!(
            responses,
            vec![
                error(Value::Null, -32700, "parse_error"),
                json!({"jsonrpc": "2.0", "id": 1, "result": {}})
            ]
        );
    }

    #[test]
    fn verification_path_is_offline() {
        let source = include_str!("mcp.rs");
        for forbidden in [
            concat!("u", "req"),
            concat!("std", "::net"),
            concat!("Tcp", "Stream"),
            concat!("Udp", "Socket"),
            concat!("signpdf", "_auth"),
        ] {
            assert!(!source.contains(forbidden));
        }
        assert!(source.contains("verify(&bytes, trust)"));
    }
}
