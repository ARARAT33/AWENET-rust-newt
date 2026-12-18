use awep2p_core::{
    identity::{AweSecret, Identity, Username},
    network_control::{self, node_admission_message, NetworkAction, NetworkControlPlane},
    network_topology::CentreLinkMode,
    user_registry::{self, UserRegistry, UserRole, UserStatus},
};
use std::{
    env, fs,
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const MAX_TEST_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

fn request_raw(addr: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut out = Vec::with_capacity(64 * 1024);
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let next_len = out.len().saturating_add(n);
                assert!(
                    next_len <= MAX_TEST_HTTP_RESPONSE_BYTES,
                    "HTTP response exceeded the {MAX_TEST_HTTP_RESPONSE_BYTES}-byte test limit"
                );
                out.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    panic!(
                        "read timed out for {}: {err}",
                        request.lines().next().unwrap_or("<request>")
                    );
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("read: {err}"),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn request(addr: &str, request: &str) -> String {
    request_raw(addr, request)
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .to_string()
}

fn get(addr: &str, path: &str) -> String {
    request(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
}

fn get_bearer_raw(addr: &str, path: &str, token: &str) -> String {
    request_raw(
        addr,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
}

fn get_bearer(addr: &str, path: &str, token: &str) -> String {
    get_bearer_raw(addr, path, token)
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .to_string()
}

fn post(addr: &str, path: &str, body: &str) -> String {
    request(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn post_raw(addr: &str, path: &str, body: &str) -> String {
    request_raw(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn post_bearer_raw(addr: &str, path: &str, body: &str, token: &str) -> String {
    request_raw(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn post_bearer(addr: &str, path: &str, body: &str, token: &str) -> String {
    post_bearer_raw(addr, path, body, token)
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .to_string()
}

fn delete_bearer_raw(addr: &str, path: &str, token: &str) -> String {
    request_raw(
        addr,
        &format!(
            "DELETE {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
}

fn login_user(addr: &str, identity: &Identity) -> String {
    let awe_id = identity.public.awe_id.to_hex();
    let challenge: serde_json::Value = serde_json::from_str(&post(
        addr,
        "/api/auth/challenge",
        &serde_json::json!({"awe_id": awe_id}).to_string(),
    ))
    .expect("AWEID login challenge JSON");
    assert_eq!(challenge["status"], "challenge_issued");
    let message = hex::decode(
        challenge["message"]
            .as_str()
            .expect("login challenge message"),
    )
    .expect("decode login challenge message");
    let signature = identity.sign(&message);
    let login: serde_json::Value = serde_json::from_str(&post(
        addr,
        "/api/auth/login",
        &serde_json::json!({
            "challenge_id": challenge["challenge_id"],
            "signature": hex::encode(signature)
        })
        .to_string(),
    ))
    .expect("AWEID login response JSON");
    assert_eq!(login["status"], "authenticated");
    login["token"]
        .as_str()
        .expect("opaque bearer session token")
        .to_string()
}

fn generated_join_token(response: &str, prefix: &str) -> String {
    let envelope: serde_json::Value =
        serde_json::from_str(response).expect("federation generation response JSON");
    assert_eq!(
        envelope.get("status").and_then(|value| value.as_str()),
        Some("generated"),
        "federation generation failed: {response}"
    );
    let encoded_config = envelope
        .get("content")
        .and_then(|value| value.as_str())
        .expect("generated federation config");
    let config: serde_json::Value =
        serde_json::from_str(encoded_config).expect("generated federation config JSON");
    let token = config
        .get("join_token")
        .and_then(|value| value.as_str())
        .expect("federation join token");
    assert!(
        token.starts_with(prefix),
        "unexpected token prefix: {token}"
    );
    assert_eq!(
        token.len(),
        prefix.len() + 64,
        "token must contain 256 random bits"
    );
    token.to_owned()
}

fn wait_for_health(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if Instant::now() >= deadline {
            panic!("node at {addr} did not become healthy");
        }
        if let Ok(mut stream) = TcpStream::connect(addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.write_all(
                format!("GET /api/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            let mut body = String::new();
            if stream.read_to_string(&mut body).is_ok() && body.contains(r#""status":"healthy""#) {
                return;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// The combined stdout/stderr of one spawned node, kept bounded so a
/// long-running smoke test cannot grow it without limit. The panic
/// diagnostics of the consensus wait include these tails, because the
/// live transport failures that matter (rejected announces, rejected
/// reports, deferred deliveries) are printed by the nodes themselves.
type NodeLog = Arc<Mutex<String>>;

const NODE_LOG_LIMIT: usize = 64 * 1024;

fn spawn_node(bin: &PathBuf, data: &PathBuf, listen: u16, ui: u16) -> (Child, NodeLog) {
    spawn_node_with_env(bin, data, listen, ui, &[])
}

fn spawn_node_with_env(
    bin: &PathBuf,
    data: &PathBuf,
    listen: u16,
    ui: u16,
    extra_env: &[(&str, &str)],
) -> (Child, NodeLog) {
    let mut command = Command::new(bin);
    command
        .env("AWE_DATA_DIR", data)
        .env("AWE_LISTEN_ADDR", format!("127.0.0.1:{listen}"))
        .env("AWE_UI_ADDR", format!("127.0.0.1:{ui}"))
        .env("AWE_NO_BROWSER", "1")
        .env("AWE_NO_NATIVE_UI", "1")
        // Keep smoke tests independent from environment variables inherited
        // from the runner; each test opts into network admission explicitly.
        .env_remove("AWE_REQUIRE_ADMITTED_PEERS")
        .env_remove("AWE_NETWORK_FOUNDER_PUBLIC_KEY")
        .env_remove("AWE_NETWORK_ALLOW_CHECKPOINT_BOOTSTRAP");
    for (key, value) in extra_env {
        command.env(*key, *value);
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node");
    let log: NodeLog = Arc::new(Mutex::new(String::new()));
    let mut pipes: Vec<Box<dyn Read + Send>> = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        pipes.push(Box::new(stdout));
    }
    if let Some(stderr) = child.stderr.take() {
        pipes.push(Box::new(stderr));
    }
    for mut stream in pipes {
        let log = Arc::clone(&log);
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut log) = log.lock() {
                            log.push_str(&String::from_utf8_lossy(&buf[..n]));
                            if log.len() > NODE_LOG_LIMIT {
                                let mut keep = log.len() - NODE_LOG_LIMIT / 2;
                                while keep < log.len() && !log.is_char_boundary(keep) {
                                    keep += 1;
                                }
                                *log = log[keep..].to_string();
                            }
                        }
                    }
                }
            }
        });
    }
    (child, log)
}

/// The last `chars` characters of one node's captured output.
fn node_log_tail(log: &NodeLog, chars: usize) -> String {
    log.lock()
        .map(|log| {
            log.chars()
                .rev()
                .take(chars)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<String>()
        })
        .unwrap_or_default()
}

/// The verifier transport diagnostics one node printed (failed, deferred
/// or rejected announces and reports), capped so a noisy node cannot
/// drown the consensus panic. These lines pinpoint which side of the
/// live transport kept a verifier's report from being delivered.
fn node_log_verifier_lines(log: &NodeLog, max_lines: usize) -> String {
    log.lock()
        .map(|log| {
            let lines: Vec<&str> = log
                .lines()
                .filter(|line| line.contains("verifier"))
                .take(max_lines)
                .collect();
            if lines.is_empty() {
                "(no verifier transport diagnostics)".to_string()
            } else {
                lines.join("\n")
            }
        })
        .unwrap_or_default()
}

#[test]
fn three_node_product_smoke() {
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let root = env::temp_dir().join(format!("awep2p-smoke-{}", std::process::id()));
    let dirs = [root.join("n1"), root.join("n2"), root.join("n3")];
    for dir in &dirs {
        fs::create_dir_all(dir).expect("create data dir");
    }
    // Give node 1 a stable test founder key so the HTTP control-plane
    // mutation signatures can be generated by this integration test.
    let founder_identity = Identity::generate(Username::new("smoke-founder".to_string()).unwrap());
    let founder_secret = AweSecret::generate(&founder_identity);
    fs::write(
        dirs[0].join("node.awesecret"),
        founder_secret
            .to_bytes()
            .expect("serialize smoke founder secret"),
    )
    .expect("write smoke founder secret");

    let mut children = Vec::new();
    let mut node_logs = Vec::new();
    for (index, (listen, ui)) in [(46101u16, 46201u16), (46102, 46202), (46103, 46203)]
        .into_iter()
        .enumerate()
    {
        let (child, log) = spawn_node(&bin, &dirs[index], listen, ui);
        children.push(child);
        node_logs.push(log);
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_health("127.0.0.1:46201");
        wait_for_health("127.0.0.1:46202");
        wait_for_health("127.0.0.1:46203");

        let site_owner_session_token = login_user("127.0.0.1:46201", &founder_identity);
        let unauthenticated_site_list = request_raw(
            "127.0.0.1:46201",
            "GET /api/sites HTTP/1.1\r\nHost: 127.0.0.1:46201\r\nConnection: close\r\n\r\n",
        );
        assert!(
            unauthenticated_site_list.starts_with("HTTP/1.1 401 Unauthorized"),
            "site management listing must require an AWEID session: {unauthenticated_site_list}"
        );
        let body=serde_json::json!({"domain":"smoke-site","version":1,"files":[{"path":"/index.html","content_type":"text/html; charset=utf-8","content":"<h1>site v1</h1>"},{"path":"/style.css","content_type":"text/css","content":"h1{}"}]}).to_string();
        let unauthenticated_publish = post_raw("127.0.0.1:46201", "/api/sites/publish", &body);
        assert!(
            unauthenticated_publish.starts_with("HTTP/1.1 401 Unauthorized"),
            "site publishing must require an AWEID session: {unauthenticated_publish}"
        );
        let published = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/publish",
            &body,
            &site_owner_session_token,
        );
        assert!(
            published.starts_with("HTTP/1.1 201 Created"),
            "site publish: {published}"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(published.split("\r\n\r\n").nth(1).unwrap_or("")).unwrap();
        let id = parsed["site_id"].as_str().unwrap().to_string();
        assert_eq!(parsed["cleanup_pending"], false);
        assert_eq!(
            parsed["owner_awe_id"],
            founder_identity.public.awe_id.to_hex()
        );
        assert_eq!(parsed["garbage_collected_objects"].as_u64(), Some(0));
        let host_objects = dirs[0].join("host/objects/objects");
        assert_eq!(
            fs::read_dir(&host_objects).unwrap().count(),
            2,
            "first publish should persist exactly two site objects"
        );
        let expected = format!("awe://site-{id}");
        assert_eq!(parsed["url"].as_str(), Some(expected.as_str()));
        let list: serde_json::Value = serde_json::from_str(&get_bearer(
            "127.0.0.1:46201",
            "/api/sites",
            &site_owner_session_token,
        ))
        .unwrap();
        assert_eq!(list["cleanup_pending"], false);
        assert!(list["sites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["site_id"] == id));
        let detail: serde_json::Value = serde_json::from_str(&get_bearer(
            "127.0.0.1:46201",
            "/api/sites/smoke-site",
            &site_owner_session_token,
        ))
        .unwrap();
        assert_eq!(detail["version"].as_u64(), Some(1));
        assert_eq!(
            detail["owner_awe_id"],
            founder_identity.public.awe_id.to_hex()
        );
        let redirect=request_raw("127.0.0.1:46201",&format!("GET /site/{id}/index.html HTTP/1.1\r\nHost: 127.0.0.1:46201\r\nConnection: close\r\n\r\n"));
        assert!(
            redirect.starts_with("HTTP/1.1 302 Found")
                && redirect.contains(&format!(
                    "Location: http://{id}.localhost:46201/site/{id}/index.html"
                )),
            "redirect: {redirect}"
        );
        let query_redirect=request_raw("127.0.0.1:46201",&format!("GET /site/{id}/index.html?lang=hy&mode=edit HTTP/1.1\r\nHost: 127.0.0.1:46201\r\nConnection: close\r\n\r\n"));
        assert!(
            query_redirect.contains(&format!(
                "Location: http://{id}.localhost:46201/site/{id}/index.html?lang=hy&mode=edit"
            )),
            "query parameters were lost during site redirect: {query_redirect}"
        );
        let served=request_raw("127.0.0.1:46201",&format!("GET /site/{id}/index.html HTTP/1.1\r\nHost: {id}.localhost:46201\r\nConnection: close\r\n\r\n"));
        assert!(
            served.starts_with("HTTP/1.1 200 OK") && served.contains("site v1"),
            "serve: {served}"
        );
        let root_asset=request_raw("127.0.0.1:46201",&format!("GET /style.css HTTP/1.1\r\nHost: {id}.localhost:46201\r\nConnection: close\r\n\r\n"));
        assert!(
            root_asset.starts_with("HTTP/1.1 200 OK") && root_asset.contains("h1{}"),
            "root-relative site asset failed: {root_asset}"
        );
        let root_index = request_raw(
            "127.0.0.1:46201",
            &format!("GET / HTTP/1.1\r\nHost: {id}.localhost:46201\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            root_index.starts_with("HTTP/1.1 200 OK") && root_index.contains("site v1"),
            "site root did not resolve to index.html: {root_index}"
        );
        let api=request_raw("127.0.0.1:46201",&format!("GET /api/status HTTP/1.1\r\nHost: {id}.localhost:46201\r\nConnection: close\r\n\r\n"));
        assert!(
            api.starts_with("HTTP/1.1 403 Forbidden"),
            "site origin API access: {api}"
        );
        let cross=request_raw("127.0.0.1:46201",&format!("GET /site/{}/index.html HTTP/1.1\r\nHost: {id}.localhost:46201\r\nConnection: close\r\n\r\n","b".repeat(64)));
        assert!(
            cross.starts_with("HTTP/1.1 403 Forbidden"),
            "cross site: {cross}"
        );
        let same = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/publish",
            &body,
            &site_owner_session_token,
        );
        assert!(
            same.starts_with("HTTP/1.1 409 Conflict"),
            "same version accepted: {same}"
        );
        let mut v2 = serde_json::from_str::<serde_json::Value>(&body).unwrap();
        v2["version"] = serde_json::json!(2);
        v2["files"][0]["content"] = serde_json::json!("<h1>site v2</h1>");
        let updated = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/publish",
            &v2.to_string(),
            &site_owner_session_token,
        );
        assert!(
            updated.starts_with("HTTP/1.1 201 Created"),
            "update: {updated}"
        );
        let updated_json: serde_json::Value =
            serde_json::from_str(updated.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(updated_json["cleanup_pending"], false);
        assert_eq!(updated_json["garbage_collected_objects"].as_u64(), Some(1));
        let new_id = updated_json["site_id"].as_str().unwrap().to_string();
        assert_ne!(id, new_id);
        assert_eq!(
            fs::read_dir(&host_objects).unwrap().count(),
            2,
            "update should collect the old index while retaining the shared stylesheet"
        );
        let old=request_raw("127.0.0.1:46201",&format!("GET /site/{id}/index.html HTTP/1.1\r\nHost: {id}.localhost:46201\r\nConnection: close\r\n\r\n"));
        assert!(
            old.starts_with("HTTP/1.1 404 Not Found"),
            "old ID still resolves: {old}"
        );
        let removed = delete_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/smoke-site",
            &site_owner_session_token,
        );
        assert!(
            removed.starts_with("HTTP/1.1 200 OK") && removed.contains("unpublished"),
            "unpublish: {removed}"
        );
        let removed_json: serde_json::Value =
            serde_json::from_str(removed.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(removed_json["cleanup_pending"], false);
        assert_eq!(removed_json["garbage_collected_objects"].as_u64(), Some(2));
        assert_eq!(
            fs::read_dir(&host_objects).unwrap().count(),
            0,
            "unpublish should reclaim all site objects that no other manifest references"
        );
        let after: serde_json::Value = serde_json::from_str(&get_bearer(
            "127.0.0.1:46201",
            "/api/sites",
            &site_owner_session_token,
        ))
        .unwrap();
        assert_eq!(after["count"].as_u64(), Some(0));
        assert_eq!(after["cleanup_pending"], false);
        let same_origin = request_raw(
            "127.0.0.1:46201",
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:46201\r\nOrigin: http://127.0.0.1:46201\r\nConnection: close\r\n\r\n",
        );
        assert!(
            same_origin.starts_with("HTTP/1.1 200 OK"),
            "same-origin browser request should work: {same_origin}"
        );
        assert!(
            !same_origin
                .split("\r\n\r\n")
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("access-control-allow-origin"),
            "local API must not emit wildcard CORS headers: {same_origin}"
        );

        let cross_origin = request_raw(
            "127.0.0.1:46201",
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:46201\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
        );
        assert!(
            cross_origin.starts_with("HTTP/1.1 403 Forbidden"),
            "cross-origin browser request must be rejected: {cross_origin}"
        );

        let rebinding = request_raw(
            "127.0.0.1:46201",
            "GET /api/status HTTP/1.1\r\nHost: attacker.example\r\nOrigin: http://attacker.example\r\nConnection: close\r\n\r\n",
        );
        assert!(
            rebinding.starts_with("HTTP/1.1 403 Forbidden"),
            "DNS-rebinding host must be rejected: {rebinding}"
        );

        let node_invite = post(
            "127.0.0.1:46201",
            "/api/federation/generate",
            r#"{"kind":"awenode","name":"E2E DC"}"#,
        );
        let node_token = generated_join_token(&node_invite, "node-");
        let repeated_node_invite = post(
            "127.0.0.1:46201",
            "/api/federation/generate",
            r#"{"kind":"awenode","name":"E2E DC"}"#,
        );
        let repeated_node_token = generated_join_token(&repeated_node_invite, "node-");
        assert_ne!(
            node_token, repeated_node_token,
            "identical inputs must not reproduce a join token"
        );

        let dc_invite = post(
            "127.0.0.1:46201",
            "/api/federation/generate",
            r#"{"kind":"awedc","name":"E2E DC","data_centre_id":"dc-e2e"}"#,
        );
        let _dc_token = generated_join_token(&dc_invite, "dc-");

        let dg_invite = post(
            "127.0.0.1:46201",
            "/api/federation/generate",
            r#"{"kind":"dgc","name":"E2E Group","owner_data_centre_id":"dc-e2e","data_centre_ids":["dc-e2e","dc-remote"]}"#,
        );
        let _dg_token = generated_join_token(&dg_invite, "dg-");

        // Malformed invitation JSON must be rejected without changing node state.
        let before_malformed_import: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46202", "/api/federation"))
                .expect("pre-malformed federation state");
        let malformed_response = request_raw(
            "127.0.0.1:46202",
            "POST /api/federation/import HTTP/1.1\r\nHost: 127.0.0.1:46202\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{",
        );
        assert!(
            malformed_response.starts_with("HTTP/1.1 400 Bad Request"),
            "malformed federation JSON must return 400: {malformed_response}"
        );
        let after_malformed_import: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46202", "/api/federation"))
                .expect("post-malformed federation state");
        assert_eq!(
            before_malformed_import, after_malformed_import,
            "malformed federation JSON must not mutate state"
        );

        // Import a valid invitation on node 2 and verify that the committed
        // federation state is visible both through HTTP and on disk.
        let invitation_envelope: serde_json::Value =
            serde_json::from_str(&node_invite).expect("node invitation envelope");
        let invitation_content = invitation_envelope
            .get("content")
            .and_then(|value| value.as_str())
            .expect("node invitation content")
            .to_owned();
        let invitation_config: serde_json::Value =
            serde_json::from_str(&invitation_content).expect("node invitation config");
        let invited_dc_id = invitation_config
            .get("data_centre_id")
            .and_then(|value| value.as_str())
            .expect("invited data-centre ID")
            .to_owned();
        let import_body = serde_json::json!({
            "kind": "awenode",
            "content": invitation_content
        })
        .to_string();
        let import_response = request_raw(
            "127.0.0.1:46202",
            &format!(
                "POST /api/federation/import HTTP/1.1\r\nHost: 127.0.0.1:46202\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                import_body.len(),
                import_body
            ),
        );
        assert!(
            import_response.starts_with("HTTP/1.1 200 OK"),
            "valid federation invitation should import: {import_response}"
        );
        let imported_state: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46202", "/api/federation"))
                .expect("imported federation state");
        assert!(
            imported_state
                .get("joined_data_centres")
                .and_then(|value| value.as_array())
                .map(|items| items
                    .iter()
                    .any(|value| value.as_str() == Some(&invited_dc_id)))
                .unwrap_or(false),
            "successful import should publish the joined data centre: {imported_state}"
        );
        let persisted_state: serde_json::Value = serde_json::from_slice(
            &fs::read(dirs[1].join("awenet.json")).expect("read persisted federation state"),
        )
        .expect("persisted federation JSON");
        assert!(
            persisted_state
                .get("joined_data_centres")
                .and_then(|value| value.as_array())
                .map(|items| items
                    .iter()
                    .any(|value| value.as_str() == Some(&invited_dc_id)))
                .unwrap_or(false),
            "successful import should persist the joined data centre: {persisted_state}"
        );

        // Force the next node's federation-state publication to fail. The API
        // must report 500, keep the old in-memory state, and clean its temp file.
        let before_failed_import: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46203", "/api/federation"))
                .expect("pre-failure federation state");
        let blocked_path = dirs[2].join("awenet.json");
        fs::remove_file(&blocked_path).expect("remove federation state file");
        fs::create_dir(&blocked_path).expect("block federation state destination");
        let failed_import_response = request_raw(
            "127.0.0.1:46203",
            &format!(
                "POST /api/federation/import HTTP/1.1\r\nHost: 127.0.0.1:46203\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                import_body.len(),
                import_body
            ),
        );
        assert!(
            failed_import_response.starts_with("HTTP/1.1 500 Internal Server Error"),
            "failed federation persistence must return 500: {failed_import_response}"
        );
        let after_failed_import: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46203", "/api/federation"))
                .expect("post-failure federation state");
        assert_eq!(
            before_failed_import, after_failed_import,
            "failed persistence must not mutate in-memory federation state"
        );
        let leaked_temp = fs::read_dir(&dirs[2])
            .expect("read node data directory")
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .any(|name| name.starts_with(".awenet.json.") && name.ends_with(".tmp"));
        assert!(
            !leaked_temp,
            "failed federation publication leaked a temp file"
        );

        for (port, ui) in [
            (46101u16, 46201u16),
            (46102u16, 46202u16),
            (46103u16, 46203u16),
        ] {
            let status = get(&format!("127.0.0.1:{ui}"), "/api/status");
            assert!(
                status.contains(r#""status":"online""#),
                "status {port}: {status}"
            );
            assert!(
                status.contains(&format!("127.0.0.1:{port}")),
                "address {port}: {status}"
            );
        }

        let storage = get("127.0.0.1:46201", "/api/storage");
        assert!(
            storage.contains(r#""capacity_bytes""#),
            "storage API: {storage}"
        );
        assert!(
            storage.contains(r#""replication_policy""#),
            "replication policy: {storage}"
        );

        let connect2 = post(
            "127.0.0.1:46201",
            "/api/connect?address=127.0.0.1%3A46102",
            "{}",
        );
        assert!(
            connect2.contains(r#""status":"connecting""#),
            "node2: {connect2}"
        );

        let connect3 = post(
            "127.0.0.1:46201",
            "/api/connect?address=127.0.0.1%3A46103",
            "{}",
        );
        assert!(
            connect3.contains(r#""status":"connecting""#),
            "node3: {connect3}"
        );

        thread::sleep(Duration::from_secs(2));

        let status = get("127.0.0.1:46201", "/api/status");
        assert!(
            status.contains(r#""active_connections":2"#),
            "connections: {status}"
        );

        // AWEID account lifecycle: self-registration proves key possession;
        // role/status mutations require a founder signature and durable snapshot.
        let founder: Identity =
            AweSecret::from_bytes(&fs::read(dirs[0].join("node.awesecret")).unwrap())
                .expect("founder node secret")
                .authenticate()
                .expect("founder identity");
        let initial_users: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/users"))
                .expect("initial user registry JSON");
        let founder_id = founder.public.awe_id.to_hex();
        assert_eq!(
            initial_users
                .get("founder_awe_id")
                .and_then(|value| value.as_str()),
            Some(founder_id.as_str()),
            "the node identity must be the seeded founder account"
        );
        assert_eq!(
            initial_users
                .get("users")
                .and_then(|value| value.as_array())
                .map(Vec::len),
            Some(1),
            "fresh node should start with only its founder account"
        );
        let founder_session_token = login_user("127.0.0.1:46201", &founder);

        let new_user = Identity::generate(Username::new("phase2-user".to_string()).unwrap());
        let registration_message =
            UserRegistry::registration_message("phase2-user", &new_user.public.public_key);
        let registration_signature = new_user.sign(&registration_message);
        let registration = post(
            "127.0.0.1:46201",
            "/api/users/register",
            &serde_json::json!({
                "username": "phase2-user",
                "public_key": hex::encode(new_user.public.public_key),
                "signature": hex::encode(registration_signature)
            })
            .to_string(),
        );
        assert!(
            registration.contains(r#""status":"created""#),
            "signed AWEID registration failed: {registration}"
        );
        let new_user_id = new_user.public.awe_id.to_hex();

        let managed_user =
            Identity::generate(Username::new("managed-user-key".to_string()).unwrap());
        let managed_registration_message =
            UserRegistry::registration_message("managed-user", &managed_user.public.public_key);
        let managed_registration_signature = managed_user.sign(&managed_registration_message);
        let managed_registration = post(
            "127.0.0.1:46201",
            "/api/users/register",
            &serde_json::json!({
                "username": "managed-user",
                "public_key": hex::encode(managed_user.public.public_key),
                "signature": hex::encode(managed_registration_signature)
            })
            .to_string(),
        );
        assert!(
            managed_registration.contains(r#""status":"created""#),
            "second signed AWEID registration failed: {managed_registration}"
        );
        let managed_user_id = managed_user.public.awe_id.to_hex();

        let session_challenge: serde_json::Value = serde_json::from_str(&post(
            "127.0.0.1:46201",
            "/api/auth/challenge",
            &serde_json::json!({"awe_id": managed_user_id, "ttl_secs": 120}).to_string(),
        ))
        .expect("AWEID login challenge JSON");
        assert_eq!(session_challenge["status"], "challenge_issued");
        let challenge_id = session_challenge["challenge_id"]
            .as_str()
            .expect("challenge id")
            .to_string();
        let challenge_message = hex::decode(
            session_challenge["message"]
                .as_str()
                .expect("domain-separated challenge message"),
        )
        .expect("decode login challenge message");
        let login_signature = managed_user.sign(&challenge_message);
        let login_response: serde_json::Value = serde_json::from_str(&post(
            "127.0.0.1:46201",
            "/api/auth/login",
            &serde_json::json!({
                "challenge_id": challenge_id,
                "signature": hex::encode(login_signature),
                "session_ttl_secs": 3600
            })
            .to_string(),
        ))
        .expect("AWEID login response JSON");
        assert_eq!(login_response["status"], "authenticated");
        let managed_session_token = login_response["token"]
            .as_str()
            .expect("opaque bearer session token")
            .to_string();

        // A site belongs to the authenticated AWEID, not to the node that
        // stores and signs its manifest. A second user may publish on this
        // node but cannot read or remove another user's management record.
        let managed_site_body = serde_json::json!({
            "domain": "managed-user-site",
            "version": 1,
            "files": [{
                "path": "/index.html",
                "content_type": "text/html; charset=utf-8",
                "content": "<h1>managed user site</h1>"
            }]
        })
        .to_string();
        let managed_site_publish = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/publish",
            &managed_site_body,
            &managed_session_token,
        );
        assert!(
            managed_site_publish.starts_with("HTTP/1.1 201 Created"),
            "managed user site publish failed: {managed_site_publish}"
        );
        let managed_site_detail = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/managed-user-site",
            &managed_session_token,
        );
        assert!(
            managed_site_detail.starts_with("HTTP/1.1 200 OK")
                && managed_site_detail.contains(&managed_user_id),
            "site owner could not read their site: {managed_site_detail}"
        );
        let founder_cross_read = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/managed-user-site",
            &site_owner_session_token,
        );
        assert!(
            founder_cross_read.starts_with("HTTP/1.1 403 Forbidden"),
            "a different AWEID must not read the user's management record: {founder_cross_read}"
        );
        let founder_cross_delete = delete_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/managed-user-site",
            &site_owner_session_token,
        );
        assert!(
            founder_cross_delete.starts_with("HTTP/1.1 403 Forbidden"),
            "a different AWEID must not unpublish the user's site: {founder_cross_delete}"
        );
        let managed_site_removed = delete_bearer_raw(
            "127.0.0.1:46201",
            "/api/sites/managed-user-site",
            &managed_session_token,
        );
        assert!(
            managed_site_removed.starts_with("HTTP/1.1 200 OK"),
            "site owner could not unpublish their site: {managed_site_removed}"
        );
        let authenticated = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/auth/session",
            &managed_session_token,
        );
        assert!(
            authenticated.starts_with("HTTP/1.1 200 OK")
                && authenticated.contains(&managed_user_id),
            "valid AWEID session was not accepted: {authenticated}"
        );

        let peer_user_registration = post(
            "127.0.0.1:46202",
            "/api/users/register",
            &serde_json::json!({
                "username": "managed-user",
                "public_key": hex::encode(managed_user.public.public_key),
                "signature": hex::encode(managed_registration_signature)
            })
            .to_string(),
        );
        assert!(
            peer_user_registration.contains(r#""status":"created""#),
            "the same AWEID could not be registered on a second node: {peer_user_registration}"
        );

        let cross_node_session = get_bearer_raw(
            "127.0.0.1:46202",
            "/api/auth/session",
            &managed_session_token,
        );
        assert!(
            cross_node_session.starts_with("HTTP/1.1 401 Unauthorized"),
            "a node-local bearer token must not authenticate on another node: {cross_node_session}"
        );

        let network_admin =
            Identity::generate(Username::new("network-admin-key".to_string()).unwrap());
        let network_admin_registration_message =
            UserRegistry::registration_message("network-admin", &network_admin.public.public_key);
        let network_admin_registration_signature =
            network_admin.sign(&network_admin_registration_message);
        let network_admin_registration = post(
            "127.0.0.1:46201",
            "/api/users/register",
            &serde_json::json!({
                "username": "network-admin",
                "public_key": hex::encode(network_admin.public.public_key),
                "signature": hex::encode(network_admin_registration_signature)
            })
            .to_string(),
        );
        assert!(
            network_admin_registration.contains(r#""status":"created""#),
            "network admin AWEID registration failed: {network_admin_registration}"
        );
        let network_admin_id = network_admin.public.awe_id.to_hex();

        let mut expected_registry = UserRegistry::new(&founder, 1);
        expected_registry
            .register(
                "phase2-user",
                &new_user.public.public_key,
                &registration_signature,
                2,
            )
            .expect("build expected first user registry sequence");
        expected_registry
            .register(
                "managed-user",
                &managed_user.public.public_key,
                &managed_registration_signature,
                3,
            )
            .expect("build expected second user registry sequence");
        expected_registry
            .register(
                "network-admin",
                &network_admin.public.public_key,
                &network_admin_registration_signature,
                4,
            )
            .expect("build expected network admin registry sequence");

        let unauthenticated_directory = request_raw(
            "127.0.0.1:46201",
            "GET /api/admin/users HTTP/1.1\r\nHost: 127.0.0.1:46201\r\nConnection: close\r\n\r\n",
        );
        assert!(
            unauthenticated_directory.starts_with("HTTP/1.1 401 Unauthorized"),
            "the account directory must require a bearer session: {unauthenticated_directory}"
        );
        let regular_user_directory = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users",
            &managed_session_token,
        );
        assert!(
            regular_user_directory.starts_with("HTTP/1.1 403 Forbidden"),
            "a regular user must not enumerate the private account directory: {regular_user_directory}"
        );

        let first_page_raw = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users?limit=2",
            &founder_session_token,
        );
        assert!(
            first_page_raw.starts_with("HTTP/1.1 200 OK"),
            "Founder could not read the first account page: {first_page_raw}"
        );
        let first_page: serde_json::Value =
            serde_json::from_str(first_page_raw.split("\r\n\r\n").nth(1).unwrap_or(""))
                .expect("first admin user page JSON");
        assert_eq!(first_page["total"].as_u64(), Some(4));
        assert_eq!(first_page["limit"].as_u64(), Some(2));
        assert_eq!(first_page["users"].as_array().map(Vec::len), Some(2));
        let cursor = first_page["next_cursor"]
            .as_str()
            .expect("next page cursor")
            .to_string();
        assert!(
            first_page["users"]
                .as_array()
                .unwrap()
                .iter()
                .all(|account| account.get("private_key").is_none()),
            "the account directory must never expose private keys"
        );

        let second_page_raw = get_bearer_raw(
            "127.0.0.1:46201",
            &format!("/api/admin/users?after={cursor}&limit=2"),
            &founder_session_token,
        );
        assert!(
            second_page_raw.starts_with("HTTP/1.1 200 OK"),
            "Founder could not read the next account page: {second_page_raw}"
        );
        let second_page: serde_json::Value =
            serde_json::from_str(second_page_raw.split("\r\n\r\n").nth(1).unwrap_or(""))
                .expect("second admin user page JSON");
        assert_eq!(second_page["users"].as_array().map(Vec::len), Some(2));
        assert!(second_page["next_cursor"].is_null());

        let mut page_ids = first_page["users"]
            .as_array()
            .unwrap()
            .iter()
            .chain(second_page["users"].as_array().unwrap())
            .map(|account| account["awe_id"].as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        page_ids.sort();
        page_ids.dedup();
        assert_eq!(
            page_ids.len(),
            4,
            "cursor pages must not repeat or skip users"
        );

        let invalid_limit = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users?limit=101",
            &founder_session_token,
        );
        assert!(
            invalid_limit.starts_with("HTTP/1.1 400 Bad Request"),
            "the account directory must reject oversized pages: {invalid_limit}"
        );
        let invalid_cursor = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users?after=not-an-awe-id",
            &founder_session_token,
        );
        assert!(
            invalid_cursor.starts_with("HTTP/1.1 400 Bad Request"),
            "the account directory must reject malformed cursors: {invalid_cursor}"
        );

        let zero_limit = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users?limit=0",
            &founder_session_token,
        );
        assert!(
            zero_limit.starts_with("HTTP/1.1 400 Bad Request"),
            "the account directory must reject an empty page size: {zero_limit}"
        );
        let duplicate_limit = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users?limit=2&limit=3",
            &founder_session_token,
        );
        assert!(
            duplicate_limit.starts_with("HTTP/1.1 400 Bad Request"),
            "the account directory must reject duplicate limits: {duplicate_limit}"
        );
        let duplicate_cursor = get_bearer_raw(
            "127.0.0.1:46201",
            &format!("/api/admin/users?after={cursor}&after={cursor}"),
            &founder_session_token,
        );
        assert!(
            duplicate_cursor.starts_with("HTTP/1.1 400 Bad Request"),
            "the account directory must reject duplicate cursors: {duplicate_cursor}"
        );
        let unsupported_query = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users?sort=role",
            &founder_session_token,
        );
        assert!(
            unsupported_query.starts_with("HTTP/1.1 400 Bad Request"),
            "the account directory must reject unsupported query keys: {unsupported_query}"
        );
        let invalid_session_token = "00".repeat(32);
        let invalid_session = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users",
            &invalid_session_token,
        );
        assert!(
            invalid_session.starts_with("HTTP/1.1 401 Unauthorized"),
            "the account directory must reject unknown bearer sessions: {invalid_session}"
        );

        let server_time = initial_users
            .get("server_time_unix")
            .and_then(|value| value.as_u64())
            .expect("user registry server time");
        let role_at = server_time + 60;
        let role_message = expected_registry
            .role_change_message(&new_user_id, UserRole::Admin, role_at)
            .expect("founder role-change message");
        let impostor = Identity::generate(Username::new("not-founder".to_string()).unwrap());
        let rejected_role = post_bearer(
            "127.0.0.1:46201",
            "/api/admin/users/role",
            &serde_json::json!({
                "awe_id": new_user_id,
                "role": "admin",
                "at_unix": role_at,
                "signature": hex::encode(impostor.sign(&role_message))
            })
            .to_string(),
            &founder_session_token,
        );
        assert!(
            rejected_role.contains("identity proof signature is invalid"),
            "non-founder role change must be rejected: {rejected_role}"
        );

        let role_signature = founder.sign(&role_message);

        let unauthenticated_role = post_raw(
            "127.0.0.1:46201",
            "/api/admin/users/role",
            &serde_json::json!({
                "awe_id": new_user_id,
                "role": "admin",
                "at_unix": role_at,
                "signature": hex::encode(role_signature)
            })
            .to_string(),
        );
        assert!(
            unauthenticated_role.starts_with("HTTP/1.1 401 Unauthorized"),
            "role changes must require an authenticated Founder session: {unauthenticated_role}"
        );
        let promoted = post_bearer(
            "127.0.0.1:46201",
            "/api/admin/users/role",
            &serde_json::json!({
                "awe_id": new_user_id,
                "role": "admin",
                "at_unix": role_at,
                "signature": hex::encode(role_signature)
            })
            .to_string(),
            &founder_session_token,
        );
        assert!(
            promoted.contains(r#""status":"updated""#) && promoted.contains(r#""role":"admin""#),
            "founder-signed promotion failed: {promoted}"
        );
        let admin_session_token = login_user("127.0.0.1:46201", &new_user);
        let admin_directory = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users?limit=1",
            &admin_session_token,
        );
        assert!(
            admin_directory.starts_with("HTTP/1.1 200 OK"),
            "an active Admin must be able to read the account directory: {admin_directory}"
        );
        expected_registry
            .set_role(&new_user_id, UserRole::Admin, role_at, &role_signature)
            .expect("advance expected registry after promotion");

        // An active Admin can suspend and reactivate ordinary User accounts.
        // The signature binds both AWE IDs and the registry sequence.
        let admin_status_at = role_at + 1;
        let admin_status_message = expected_registry
            .admin_status_change_message(
                &new_user_id,
                &managed_user_id,
                UserStatus::Suspended,
                admin_status_at,
                server_time,
            )
            .expect("admin moderation message");
        let admin_status_signature = new_user.sign(&admin_status_message);
        let admin_suspended_body = serde_json::json!({
            "actor_awe_id": new_user_id,
            "awe_id": managed_user_id,
            "status": "suspended",
            "at_unix": admin_status_at,
            "signature": hex::encode(admin_status_signature)
        })
        .to_string();
        let admin_suspended = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users/status",
            &admin_suspended_body,
            &admin_session_token,
        );
        assert!(
            admin_suspended.starts_with("HTTP/1.1 200 OK")
                && admin_suspended.contains(r#""status":"suspended""#)
                && admin_suspended.contains(&format!(r#""actor_awe_id":"{new_user_id}""#)),
            "active admin could not suspend a regular user: {admin_suspended}"
        );
        let suspended_session = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/auth/session",
            &managed_session_token,
        );
        assert!(
            suspended_session.starts_with("HTTP/1.1 401 Unauthorized"),
            "suspending an account must revoke its existing session: {suspended_session}"
        );

        expected_registry
            .admin_set_status(
                &new_user_id,
                &managed_user_id,
                UserStatus::Suspended,
                admin_status_at,
                server_time,
                &admin_status_signature,
            )
            .expect("advance expected registry after admin suspension");

        let replayed_admin_status = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users/status",
            &admin_suspended_body,
            &admin_session_token,
        );
        assert!(
            replayed_admin_status.starts_with("HTTP/1.1 403 Forbidden"),
            "admin moderation signature replay was not rejected: {replayed_admin_status}"
        );

        let reactivate_at = admin_status_at + 1;
        let reactivate_message = expected_registry
            .admin_status_change_message(
                &new_user_id,
                &managed_user_id,
                UserStatus::Active,
                reactivate_at,
                server_time,
            )
            .expect("admin reactivation message");
        let reactivate_signature = new_user.sign(&reactivate_message);
        let reactivated = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users/status",
            &serde_json::json!({
                "actor_awe_id": new_user_id,
                "awe_id": managed_user_id,
                "status": "active",
                "at_unix": reactivate_at,
                "signature": hex::encode(reactivate_signature)
            })
            .to_string(),
            &admin_session_token,
        );
        assert!(
            reactivated.starts_with("HTTP/1.1 200 OK")
                && reactivated.contains(r#""status":"active""#),
            "active admin could not reactivate a regular user: {reactivated}"
        );
        let reactivated_old_session = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/auth/session",
            &managed_session_token,
        );
        assert!(
            reactivated_old_session.starts_with("HTTP/1.1 401 Unauthorized"),
            "reactivation must not revive a session from the previous account sequence: {reactivated_old_session}"
        );

        let renewed_challenge: serde_json::Value = serde_json::from_str(&post(
            "127.0.0.1:46201",
            "/api/auth/challenge",
            &serde_json::json!({"awe_id": managed_user_id, "ttl_secs": 120}).to_string(),
        ))
        .expect("renewed AWEID login challenge JSON");
        let renewed_challenge_message = hex::decode(
            renewed_challenge["message"]
                .as_str()
                .expect("renewed challenge message"),
        )
        .expect("decode renewed challenge message");
        let renewed_signature = managed_user.sign(&renewed_challenge_message);
        let renewed_login: serde_json::Value = serde_json::from_str(&post(
            "127.0.0.1:46201",
            "/api/auth/login",
            &serde_json::json!({
                "challenge_id": renewed_challenge["challenge_id"],
                "signature": hex::encode(renewed_signature),
                "session_ttl_secs": 3600
            })
            .to_string(),
        ))
        .expect("renewed AWEID login response JSON");
        assert_eq!(renewed_login["status"], "authenticated");
        let renewed_session_token = renewed_login["token"]
            .as_str()
            .expect("renewed bearer session token")
            .to_string();

        expected_registry
            .admin_set_status(
                &new_user_id,
                &managed_user_id,
                UserStatus::Active,
                reactivate_at,
                server_time,
                &reactivate_signature,
            )
            .expect("advance expected registry after admin reactivation");

        let logout = request_raw(
            "127.0.0.1:46201",
            &format!(
                "POST /api/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:46201\r\nAuthorization: Bearer {renewed_session_token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            logout.starts_with("HTTP/1.1 200 OK") && logout.contains(r#""revoked":true"#),
            "explicit logout did not revoke the active session: {logout}"
        );

        let logged_out_session = get_bearer_raw(
            "127.0.0.1:46201",
            "/api/auth/session",
            &renewed_session_token,
        );
        assert!(
            logged_out_session.starts_with("HTTP/1.1 401 Unauthorized"),
            "a logged-out bearer token remained valid: {logged_out_session}"
        );

        // Admins cannot promote accounts; role assignment remains founder-only.
        let attempted_promotion_at = reactivate_at + 1;
        let attempted_promotion_message = expected_registry
            .role_change_message(&managed_user_id, UserRole::Admin, attempted_promotion_at)
            .expect("founder role-change message for admin restriction test");
        let attempted_promotion = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users/role",
            &serde_json::json!({
                "awe_id": managed_user_id,
                "role": "admin",
                "at_unix": attempted_promotion_at,
                "signature": hex::encode(new_user.sign(&attempted_promotion_message))
            })
            .to_string(),
            &admin_session_token,
        );
        assert!(
            attempted_promotion.starts_with("HTTP/1.1 403 Forbidden"),
            "admin was able to promote another account: {attempted_promotion}"
        );

        // Admins cannot manage the founder or another privileged account.
        let protected_target = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users/status",
            &serde_json::json!({
                "actor_awe_id": new_user_id,
                "awe_id": founder_id,
                "status": "suspended",
                "at_unix": attempted_promotion_at,
                "signature": hex::encode([0u8; 64])
            })
            .to_string(),
            &admin_session_token,
        );
        assert!(
            protected_target.starts_with("HTTP/1.1 403 Forbidden")
                && protected_target
                    .contains("administrators may only manage regular user accounts"),
            "admin could target the founder account: {protected_target}"
        );

        // Founder retains authority over administrators and can suspend one.
        let status_at = attempted_promotion_at + 1;
        let status_message = expected_registry
            .status_change_message(&new_user_id, UserStatus::Suspended, status_at)
            .expect("founder status-change message");
        let status_signature = founder.sign(&status_message);
        let suspended = post_bearer(
            "127.0.0.1:46201",
            "/api/admin/users/status",
            &serde_json::json!({
                "awe_id": new_user_id,
                "status": "suspended",
                "at_unix": status_at,
                "signature": hex::encode(status_signature)
            })
            .to_string(),
            &founder_session_token,
        );
        assert!(
            suspended.contains(r#""status":"updated""#)
                && suspended.contains(r#""status":"suspended""#),
            "founder-signed suspension failed: {suspended}"
        );
        expected_registry
            .set_status(
                &new_user_id,
                UserStatus::Suspended,
                status_at,
                &status_signature,
            )
            .expect("advance expected registry after founder suspension");

        let suspended_admin_attempt = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/admin/users/status",
            &serde_json::json!({
                "actor_awe_id": new_user_id,
                "awe_id": managed_user_id,
                "status": "suspended",
                "at_unix": status_at + 1,
                "signature": hex::encode([0u8; 64])
            })
            .to_string(),
            &admin_session_token,
        );
        assert!(
            suspended_admin_attempt.starts_with("HTTP/1.1 401 Unauthorized"),
            "suspended admin retained moderation rights: {suspended_admin_attempt}"
        );

        let network_admin_role_at = status_at + 2;
        let network_admin_role_message = expected_registry
            .role_change_message(&network_admin_id, UserRole::Admin, network_admin_role_at)
            .expect("network admin founder role-change message");
        let network_admin_role_signature = founder.sign(&network_admin_role_message);
        let network_admin_promoted = post_bearer(
            "127.0.0.1:46201",
            "/api/admin/users/role",
            &serde_json::json!({
                "awe_id": network_admin_id,
                "role": "admin",
                "at_unix": network_admin_role_at,
                "signature": hex::encode(network_admin_role_signature)
            })
            .to_string(),
            &founder_session_token,
        );
        assert!(
            network_admin_promoted.contains(r#""status":"updated""#)
                && network_admin_promoted.contains(r#""role":"admin""#),
            "founder could not promote network admin: {network_admin_promoted}"
        );
        expected_registry
            .set_role(
                &network_admin_id,
                UserRole::Admin,
                network_admin_role_at,
                &network_admin_role_signature,
            )
            .expect("advance expected registry after network admin promotion");

        let user_detail: serde_json::Value = serde_json::from_str(&get(
            "127.0.0.1:46201",
            &format!("/api/users/{new_user_id}"),
        ))
        .expect("admin user detail JSON");
        assert_eq!(
            user_detail
                .pointer("/user/role")
                .and_then(|value| value.as_str()),
            Some("admin")
        );
        assert_eq!(
            user_detail
                .pointer("/user/status")
                .and_then(|value| value.as_str()),
            Some("suspended")
        );
        let managed_detail: serde_json::Value = serde_json::from_str(&get(
            "127.0.0.1:46201",
            &format!("/api/users/{managed_user_id}"),
        ))
        .expect("managed user detail JSON");
        assert_eq!(
            managed_detail
                .pointer("/user/status")
                .and_then(|value| value.as_str()),
            Some("active")
        );

        let durable_users = user_registry::load(&dirs[0].join("users.json"), &founder)
            .expect("founder-signed durable user registry");
        assert_eq!(
            durable_users.get(&new_user_id).map(|account| account.role),
            Some(UserRole::Admin)
        );
        assert_eq!(
            durable_users
                .get(&new_user_id)
                .map(|account| account.status),
            Some(UserStatus::Suspended)
        );
        assert_eq!(
            durable_users
                .get(&managed_user_id)
                .map(|account| account.status),
            Some(UserStatus::Active)
        );
        assert_eq!(
            durable_users
                .get(&network_admin_id)
                .map(|account| (account.role, account.status)),
            Some((UserRole::Admin, UserStatus::Active))
        );

        // A failed disk publish must not make a newly registered account
        // visible in memory. Replace the target file with a directory so the
        // atomic rename fails, then restore the original signed snapshot.
        let unpersisted_user =
            Identity::generate(Username::new("disk-failure-user".to_string()).unwrap());
        let unpersisted_message = UserRegistry::registration_message(
            "disk-failure-user",
            &unpersisted_user.public.public_key,
        );
        let unpersisted_signature = unpersisted_user.sign(&unpersisted_message);
        let users_path = dirs[0].join("users.json");
        let backup_path = dirs[0].join("users.json.backup");
        fs::rename(&users_path, &backup_path).expect("move signed user registry for failure test");
        fs::create_dir(&users_path).expect("create blocking registry directory");
        let failed_registration = post_raw(
            "127.0.0.1:46201",
            "/api/users/register",
            &serde_json::json!({
                "username": "disk-failure-user",
                "public_key": hex::encode(unpersisted_user.public.public_key),
                "signature": hex::encode(unpersisted_signature)
            })
            .to_string(),
        );
        assert!(
            failed_registration.starts_with("HTTP/1.1 500 Internal Server Error"),
            "registry persistence failure must return HTTP 500: {failed_registration}"
        );
        let in_memory_users = get("127.0.0.1:46201", "/api/users");
        assert!(
            !in_memory_users.contains(&unpersisted_user.public.awe_id.to_hex()),
            "failed persistence must not publish the candidate registry: {in_memory_users}"
        );
        let leftover_temps = fs::read_dir(&dirs[0])
            .unwrap()
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".awenet-users-")
            })
            .count();
        assert_eq!(
            leftover_temps, 0,
            "failed registry save must clean its temporary file"
        );
        fs::remove_dir(&users_path).expect("remove blocking registry directory");
        fs::rename(&backup_path, &users_path).expect("restore signed user registry");
        user_registry::load(&users_path, &founder).expect("restored signed user registry");

        let node2_wallet_before: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46202", "/api/onebank/wallet"))
                .expect("node2 wallet before json");
        let node2_id = node2_wallet_before
            .get("awe_id")
            .and_then(|v| v.as_str())
            .expect("node2 AWEID")
            .to_string();
        let wallet_before: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/onebank/wallet"))
                .expect("wallet before json");
        let onecoin_send = post(
            "127.0.0.1:46201",
            "/api/onebank/wallet/send",
            &format!(r#"{{"recipient":"{node2_id}","amount_coins":1,"memo":"E2E fee test"}}"#),
        );
        assert!(
            onecoin_send.contains(r#""status":"accepted""#),
            "ONECOIN send: {onecoin_send}"
        );
        assert!(
            onecoin_send.contains(r#""fee_bps":100"#),
            "ONEBANK fee: {onecoin_send}"
        );
        let wallet_after: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/onebank/wallet"))
                .expect("wallet after json");
        let receiver_deadline = Instant::now() + Duration::from_secs(5);
        let node2_wallet_after: serde_json::Value = loop {
            let current: serde_json::Value =
                serde_json::from_str(&get("127.0.0.1:46202", "/api/onebank/wallet"))
                    .expect("node2 wallet after json");
            let before_balance = node2_wallet_before
                .get("balance_atoms")
                .and_then(|v| v.as_u64())
                .expect("receiver balance");
            let current_balance = current
                .get("balance_atoms")
                .and_then(|v| v.as_u64())
                .expect("receiver current balance");
            if current_balance == before_balance + 1_000_000_000_000_000_000u64 {
                break current;
            }
            if Instant::now() >= receiver_deadline {
                panic!("recipient wallet did not receive transfer: {current}");
            }
            thread::sleep(Duration::from_millis(100));
        };
        let before = wallet_before
            .get("balance_atoms")
            .and_then(|v| v.as_u64())
            .expect("sender balance");
        let after = wallet_after
            .get("balance_atoms")
            .and_then(|v| v.as_u64())
            .expect("sender after");
        let receiver_before = node2_wallet_before
            .get("balance_atoms")
            .and_then(|v| v.as_u64())
            .expect("receiver balance");
        let receiver_after = node2_wallet_after
            .get("balance_atoms")
            .and_then(|v| v.as_u64())
            .expect("receiver after");
        assert_eq!(
            before - after,
            1_010_000_000_000_000_000u64,
            "sender pays amount plus 1% fee"
        );
        assert_eq!(
            receiver_after - receiver_before,
            1_000_000_000_000_000_000u64,
            "receiver gets exact amount"
        );
        let message = post(
            "127.0.0.1:46201",
            "/api/messenger/send",
            &format!(r#"{{"recipient":"{node2_id}","text":"AWEP2P-E2E-MESSENGER"}}"#),
        );
        assert!(
            message.contains(r#""status":"sent""#),
            "messenger send: {message}"
        );
        // Direct messages must be end-to-end sealed, never plaintext
        // inside the hop-encrypted transport.
        assert!(
            message.contains(r#""e2e":true"#),
            "messenger send must report e2e: {message}"
        );
        let message_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let received = get("127.0.0.1:46202", "/api/messenger");
            if received.contains("AWEP2P-E2E-MESSENGER")
                && received.contains(r#""state":"delivered""#)
                && received.contains(r#""e2e":true"#)
                && received.contains(r#""direct_message_plaintext_fallback":false"#)
            {
                break;
            }
            if Instant::now() >= message_deadline {
                panic!("messenger delivery not observed: {received}");
            }
            thread::sleep(Duration::from_millis(100));
        }

        // Forward-secrecy prekeys: request node2's bundle, wait until
        // node1 stores the verified bundle, then the next DM must be
        // prekey-sealed and delivered as forward-secret.
        let prekey_request = post(
            "127.0.0.1:46201",
            "/api/messenger/prekeys/request",
            &format!(r#"{{"recipient":"{node2_id}"}}"#),
        );
        assert!(
            prekey_request.contains(r#""status":"requested""#),
            "prekey request: {prekey_request}"
        );
        let bundle_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let prekeys = get("127.0.0.1:46201", "/api/messenger/prekeys");
            if prekeys.contains(&node2_id) && prekeys.contains(r#""peer_bundles_known":1"#) {
                break;
            }
            if Instant::now() >= bundle_deadline {
                panic!("prekey bundle not stored: {prekeys}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let fs_message = post(
            "127.0.0.1:46201",
            "/api/messenger/send",
            &format!(r#"{{"recipient":"{node2_id}","text":"AWEP2P-FORWARD-SECRET"}}"#),
        );
        assert!(
            fs_message.contains(r#""forward_secrecy":true"#)
                && fs_message.contains("awe.messenger.e2e.prekey.v1"),
            "prekey DM must report forward secrecy: {fs_message}"
        );
        let fs_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let received = get("127.0.0.1:46202", "/api/messenger");
            if received.contains("AWEP2P-FORWARD-SECRET")
                && received.contains(r#""forward_secrecy":true"#)
            {
                break;
            }
            if Instant::now() >= fs_deadline {
                panic!("forward-secret delivery not observed: {received}");
            }
            thread::sleep(Duration::from_millis(100));
        }

        let group_create = post(
            "127.0.0.1:46201",
            "/api/groups/create",
            &format!(r#"{{"title":"E2E Group","members":["{node2_id}"]}}"#),
        );
        assert!(
            group_create.contains(r#""status":"created""#),
            "group create: {group_create}"
        );
        let group: serde_json::Value =
            serde_json::from_str(&group_create).expect("group create json");
        let group_id = group
            .get("group")
            .and_then(|g| g.get("id"))
            .and_then(|v| v.as_str())
            .expect("group id");
        let group_sync_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let groups = get("127.0.0.1:46202", "/api/groups");
            if groups.contains(group_id) && groups.contains("E2E Group") {
                break;
            }
            if Instant::now() >= group_sync_deadline {
                panic!("group sync not observed: {groups}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        // Explicit plaintext request is refused, never downgraded:
        // the unified group scheme has no plaintext fallback.
        let plaintext_send = post(
            "127.0.0.1:46201",
            "/api/groups/send",
            &format!(r#"{{"group_id":"{group_id}","text":"AWEP2P-PLAINTEXT-GROUP","e2e":false}}"#),
        );
        assert!(
            plaintext_send.contains("plaintext group send is disabled")
                && plaintext_send.contains(r#""plaintext_fallback":false"#)
                && !plaintext_send.contains(r#""status":"sent""#),
            "e2e:false must be refused: {plaintext_send}"
        );
        let group_send = post(
            "127.0.0.1:46201",
            "/api/groups/send",
            &format!(r#"{{"group_id":"{group_id}","text":"AWEP2P-E2E-GROUP","e2e":true}}"#),
        );
        assert!(
            group_send.contains(r#""status":"sent""#)
                && group_send.contains(r#""delivered_members":1"#)
                && group_send.contains(r#""e2e":true"#)
                && group_send.contains("awe.group.e2e.v1")
                && group_send.contains(r#""plaintext_fallback":false"#)
                && group_send.contains(r#""key_distributed_members":1"#),
            "group send must be sender-key E2E with key distribution: {group_send}"
        );
        let group_message_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let groups = get("127.0.0.1:46202", "/api/groups");
            if groups.contains("AWEP2P-E2E-GROUP") && groups.contains(r#""e2e":true"#) {
                // Per-group E2E key state: receiver knows Alice's
                // sender chain and has no own chain yet; the refused
                // plaintext text never arrived.
                assert!(
                    groups.contains(r#""known_sender_keys":1"#)
                        && groups.contains(r#""own_epoch":null"#)
                        && !groups.contains("AWEP2P-PLAINTEXT-GROUP"),
                    "per-group e2e state / plaintext leak: {groups}"
                );
                break;
            }
            if Instant::now() >= group_message_deadline {
                panic!("group message not observed: {groups}");
            }
            thread::sleep(Duration::from_millis(100));
        }

        // Membership change rotates the sender epoch: removing node2
        // drops its local group state, a send then delivers to nobody,
        // and re-adding redistributes the new epoch so node2 reads again.
        let remove_member = post(
            "127.0.0.1:46201",
            "/api/groups/members",
            &format!(r#"{{"group_id":"{group_id}","remove":["{node2_id}"]}}"#),
        );
        assert!(
            remove_member.contains(r#""status":"updated""#)
                && remove_member.contains(r#""epoch_rotated":true"#)
                && remove_member.contains(r#""epoch":2"#),
            "member removal must rotate epoch: {remove_member}"
        );
        let removed_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let groups = get("127.0.0.1:46202", "/api/groups");
            if !groups.contains(group_id) {
                break;
            }
            if Instant::now() >= removed_deadline {
                panic!("removed member kept group state: {groups}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let solo_send = post(
            "127.0.0.1:46201",
            "/api/groups/send",
            &format!(r#"{{"group_id":"{group_id}","text":"AWEP2P-GROUP-AFTER-REMOVAL"}}"#),
        );
        assert!(
            solo_send.contains(r#""delivered_members":0"#)
                && solo_send.contains(r#""key_distributed_members":0"#)
                && solo_send.contains(r#""epoch":2"#),
            "send after removal must reach nobody: {solo_send}"
        );
        let readd_member = post(
            "127.0.0.1:46201",
            "/api/groups/members",
            &format!(r#"{{"group_id":"{group_id}","add":["{node2_id}"]}}"#),
        );
        assert!(
            readd_member.contains(r#""status":"updated""#) && readd_member.contains(r#""epoch":3"#),
            "re-adding must rotate again: {readd_member}"
        );
        let rejoin_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let groups = get("127.0.0.1:46202", "/api/groups");
            if groups.contains(group_id) {
                break;
            }
            if Instant::now() >= rejoin_deadline {
                panic!("re-added member did not regain group: {groups}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let rejoined_send = post(
            "127.0.0.1:46201",
            "/api/groups/send",
            &format!(r#"{{"group_id":"{group_id}","text":"AWEP2P-GROUP-REJOINED"}}"#),
        );
        assert!(
            rejoined_send.contains(r#""delivered_members":1"#)
                && rejoined_send.contains(r#""key_distributed_members":1"#)
                && rejoined_send.contains(r#""epoch":3"#),
            "rejoined send must distribute new epoch: {rejoined_send}"
        );
        let rejoined_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let groups = get("127.0.0.1:46202", "/api/groups");
            if groups.contains("AWEP2P-GROUP-REJOINED")
                && !groups.contains("AWEP2P-GROUP-AFTER-REMOVAL")
            {
                break;
            }
            if Instant::now() >= rejoined_deadline {
                panic!("rejoined message not observed or removal leak: {groups}");
            }
            thread::sleep(Duration::from_millis(100));
        }

        let channel_create = post(
            "127.0.0.1:46201",
            "/api/channels/create",
            r#"{"title":"E2E Channel"}"#,
        );
        assert!(
            channel_create.contains(r#""status":"created""#),
            "channel create: {channel_create}"
        );
        let channel: serde_json::Value =
            serde_json::from_str(&channel_create).expect("channel create json");
        let channel_id = channel
            .get("channel")
            .and_then(|g| g.get("id"))
            .and_then(|v| v.as_str())
            .expect("channel id");
        let channel_sync_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let channels = get("127.0.0.1:46202", "/api/channels");
            if channels.contains(channel_id) && channels.contains("E2E Channel") {
                break;
            }
            if Instant::now() >= channel_sync_deadline {
                panic!("channel sync not observed: {channels}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let subscribe = post(
            "127.0.0.1:46202",
            "/api/channels/subscribe",
            &format!(r#"{{"channel_id":"{channel_id}"}}"#),
        );
        assert!(
            subscribe.contains(r#""status":"subscribed""#),
            "subscribe: {subscribe}"
        );
        assert!(
            subscribe.contains(r#""owner_notified":true"#),
            "owner notification was not acknowledged: {subscribe}"
        );
        let subscriber_channels = get("127.0.0.1:46202", "/api/channels");
        assert!(
            subscriber_channels.contains(&format!(r#""{node2_id}""#)),
            "subscriber state: {subscriber_channels}"
        );
        let owner_channels_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let owner_channels = get("127.0.0.1:46201", "/api/channels");
            if owner_channels.contains(&format!(r#""{node2_id}""#)) {
                break;
            }
            if Instant::now() >= owner_channels_deadline {
                panic!("owner did not receive subscription: {owner_channels}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let publish = post(
            "127.0.0.1:46201",
            "/api/channels/publish",
            &format!(r#"{{"channel_id":"{channel_id}","text":"AWEP2P-E2E-CHANNEL"}}"#),
        );
        assert!(
            publish.contains(r#""status":"published""#),
            "publish: {publish}"
        );
        let channel_message_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let channels = get("127.0.0.1:46202", "/api/channels");
            if channels.contains("AWEP2P-E2E-CHANNEL") {
                break;
            }
            if Instant::now() >= channel_message_deadline {
                panic!("channel message not observed: {channels}");
            }
            thread::sleep(Duration::from_millis(100));
        }

        let ui = get("127.0.0.1:46201", "/");
        assert!(
            ui.contains("<title>AWENET"),
            "desktop UI title must identify AWENET: {ui}"
        );
        let i18n_hy = get("127.0.0.1:46201", "/api/i18n/messages?locale=hy");
        assert!(
            i18n_hy.contains(r#""status":"ok""#) && i18n_hy.contains("Հիմնադրի"),
            "Armenian economy catalog must be served: {i18n_hy}"
        );
        let i18n_en = get("127.0.0.1:46201", "/api/i18n/messages?locale=en");
        assert!(
            i18n_en.contains(r#""status":"ok""#) && i18n_en.contains("Founder-published tasks"),
            "English economy catalog must be served: {i18n_en}"
        );
        let i18n_bad = get("127.0.0.1:46201", "/api/i18n/messages?locale=fr");
        assert!(
            i18n_bad.contains(r#""status":"error""#)
                && i18n_bad.contains("locale must be en or hy"),
            "unknown locale must be rejected: {i18n_bad}"
        );
        let i18n_js = get("127.0.0.1:46201", "/i18n.js");
        assert!(
            i18n_js.contains("AWEI18N"),
            "i18n.js loader must be served by the node: {i18n_js}"
        );
        let store = get("127.0.0.1:46201", "/api/store/catalog");
        assert!(store.contains(r#""status":"ok""#), "store API: {store}");

        // Exercise the real HTTP network control plane with founder-signed
        // mutations. The test mirrors the signing sequence locally and checks
        // the persisted snapshot after all lifecycle operations.
        let network_admin_session_token = login_user("127.0.0.1:46201", &network_admin);
        // Admit the identity of the already-running second smoke-test node,
        // not a synthetic key unrelated to a live Node process.
        let admitted_node_identity = AweSecret::from_bytes(
            &fs::read(dirs[1].join("node.awesecret")).expect("read second node identity"),
        )
        .expect("decode second node identity")
        .authenticate()
        .expect("authenticate second node identity");

        let initial_control: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/network/control"))
                .expect("initial network control JSON");
        assert_eq!(initial_control["status"], "ok");
        let expected_founder_id = founder_identity.public.awe_id.to_hex();
        assert_eq!(
            initial_control["founder_awe_id"].as_str(),
            Some(expected_founder_id.as_str()),
            "the control plane must be pinned to the node's installed founder identity"
        );
        let initial_time = initial_control["updated_at_unix"]
            .as_u64()
            .expect("initial network control timestamp");
        let mut signing_state = NetworkControlPlane::new(&founder_identity, initial_time);

        // An active Admin may change structural topology, but cannot forge
        // telemetry or use a regular user's key to mutate the control plane.
        let admin_centre = NetworkAction::CreateCentre {
            centre_id: "dc-admin-temporary".into(),
        };
        let admin_at = signing_state
            .updated_at_unix()
            .checked_add(1)
            .expect("admin network mutation timestamp");
        let admin_message = signing_state
            .admin_signing_message(
                expected_registry.sequence(),
                &network_admin_id,
                &admin_centre,
                admin_at,
            )
            .expect("build admin topology signing message");
        let admin_signature = network_admin.sign(&admin_message);
        let admin_body = serde_json::json!({
            "actor_awe_id": network_admin_id,
            "action": admin_centre,
            "at_unix": admin_at,
            "signature": hex::encode(admin_signature)
        })
        .to_string();
        let unauthenticated_network =
            post_raw("127.0.0.1:46201", "/api/network/control", &admin_body);
        assert!(
            unauthenticated_network.starts_with("HTTP/1.1 401 Unauthorized"),
            "network mutations must require an authenticated session: {unauthenticated_network}"
        );
        let mismatched_network_session = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &admin_body,
            &founder_session_token,
        );
        assert!(
            mismatched_network_session.starts_with("HTTP/1.1 403 Forbidden"),
            "the bearer session must match actor_awe_id: {mismatched_network_session}"
        );
        let admin_applied = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &admin_body,
            &network_admin_session_token,
        );
        assert!(
            admin_applied.starts_with("HTTP/1.1 200 OK")
                && admin_applied.contains(r#""actor_awe_id":"#),
            "active admin could not create a data centre: {admin_applied}"
        );
        signing_state
            .apply_authorized(
                &expected_registry,
                &network_admin_id,
                &admin_centre,
                admin_at,
                admin_at,
                &admin_signature,
            )
            .expect("mirror accepted admin topology mutation");
        let admin_status: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/network/control"))
                .expect("admin network control status");
        assert_eq!(
            admin_status["last_actor_awe_id"].as_str(),
            Some(network_admin_id.as_str())
        );
        let admin_snapshot =
            network_control::load(&dirs[0].join("network-control.json"), &founder_identity)
                .expect("durable founder-signed snapshot after admin mutation");
        assert_eq!(
            admin_snapshot.last_actor_awe_id(),
            Some(network_admin_id.as_str())
        );

        // An Admin may not insert an arbitrary, unverified node ID. The new
        // admission action requires proof from the key that will own the Node ID.
        let admission_at = signing_state.updated_at_unix() + 1;
        let unverified_add = NetworkAction::AddNode {
            centre_id: "dc-admin-temporary".into(),
            node_id: "unverified-node".into(),
        };
        let unverified_message = signing_state
            .admin_signing_message(
                expected_registry.sequence(),
                &network_admin_id,
                &unverified_add,
                admission_at,
            )
            .expect("build unverified node mutation");
        let unverified_signature = network_admin.sign(&unverified_message);
        let unverified_response = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &serde_json::json!({
                "actor_awe_id": network_admin_id,
                "action": unverified_add,
                "at_unix": admission_at,
                "signature": hex::encode(unverified_signature)
            })
            .to_string(),
            &network_admin_session_token,
        );
        assert!(
            unverified_response.starts_with("HTTP/1.1 403 Forbidden")
                && unverified_response.contains("reserved for the founder or runtime telemetry"),
            "Admin inserted a node without admission proof: {unverified_response}"
        );

        let next_sequence = signing_state
            .next_sequence()
            .expect("next node admission sequence");
        let proof_message = node_admission_message(
            signing_state.founder_awe_id(),
            "dc-admin-temporary",
            &admitted_node_identity.public.public_key,
            next_sequence,
            admission_at,
        )
        .expect("build node admission proof message");
        let invalid_admission = NetworkAction::AdmitNode {
            centre_id: "dc-admin-temporary".into(),
            public_key: admitted_node_identity.public.public_key,
            proof_signature: managed_user.sign(&proof_message),
        };
        let invalid_admin_message = signing_state
            .admin_signing_message(
                expected_registry.sequence(),
                &network_admin_id,
                &invalid_admission,
                admission_at,
            )
            .expect("build invalid admission admin message");
        let invalid_admin_signature = network_admin.sign(&invalid_admin_message);
        let invalid_admission_response = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &serde_json::json!({
                "actor_awe_id": network_admin_id,
                "action": invalid_admission,
                "at_unix": admission_at,
                "signature": hex::encode(invalid_admin_signature)
            })
            .to_string(),
            &network_admin_session_token,
        );
        assert!(
            invalid_admission_response.starts_with("HTTP/1.1 403 Forbidden")
                && invalid_admission_response.contains("proof-of-possession signature is invalid"),
            "node admission accepted a proof from the wrong key: {invalid_admission_response}"
        );

        let proof_output = Command::new(&bin)
            .arg("admission-proof")
            .arg(dirs[1].join("node.awesecret"))
            .arg(signing_state.founder_awe_id())
            .arg("dc-admin-temporary")
            .arg(next_sequence.to_string())
            .arg(admission_at.to_string())
            .output()
            .expect("run joining-node admission proof CLI");
        assert!(
            proof_output.status.success(),
            "admission proof CLI failed: {}",
            String::from_utf8_lossy(&proof_output.stderr)
        );
        let proof_json: serde_json::Value =
            serde_json::from_slice(&proof_output.stdout).expect("admission proof CLI JSON");
        assert_eq!(
            proof_json["node_awe_id"],
            admitted_node_identity.public.awe_id.to_hex()
        );
        let admit_node: NetworkAction =
            serde_json::from_value(proof_json["action"].clone()).expect("CLI AdmitNode action");
        let NetworkAction::AdmitNode {
            public_key,
            proof_signature,
            ..
        } = &admit_node
        else {
            panic!("admission proof CLI must emit an AdmitNode action");
        };
        assert_eq!(*public_key, admitted_node_identity.public.public_key);
        assert!(Identity::verify(
            public_key,
            &proof_message,
            proof_signature
        ));
        let admit_admin_message = signing_state
            .admin_signing_message(
                expected_registry.sequence(),
                &network_admin_id,
                &admit_node,
                admission_at,
            )
            .expect("build node admission admin message");
        let admit_admin_signature = network_admin.sign(&admit_admin_message);
        let admitted_response = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &serde_json::json!({
                "actor_awe_id": network_admin_id,
                "action": admit_node,
                "at_unix": admission_at,
                "signature": hex::encode(admit_admin_signature)
            })
            .to_string(),
            &network_admin_session_token,
        );
        assert!(
            admitted_response.starts_with("HTTP/1.1 200 OK"),
            "Admin could not admit a node with valid node proof: {admitted_response}"
        );
        signing_state
            .apply_authorized(
                &expected_registry,
                &network_admin_id,
                &admit_node,
                admission_at,
                admission_at,
                &admit_admin_signature,
            )
            .expect("mirror the authenticated node admission");
        let admitted_id = admitted_node_identity.public.awe_id.to_hex();
        let admitted_topology: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/network/control"))
                .expect("admitted topology JSON");
        let admitted_record = &admitted_topology["topology"]["centres"]["dc-admin-temporary"]
            ["nodes"][admitted_id.as_str()];
        assert_eq!(
            admitted_record["public_key"],
            serde_json::json!(admitted_node_identity.public.public_key)
        );
        assert_eq!(
            admitted_record["admitted_at_unix"].as_u64(),
            Some(admission_at)
        );
        let durable_admission =
            network_control::load(&dirs[0].join("network-control.json"), &founder_identity)
                .expect("durable node admission snapshot");
        assert_eq!(
            durable_admission.topology().centres["dc-admin-temporary"].nodes[&admitted_id]
                .public_key,
            Some(admitted_node_identity.public.public_key)
        );

        let forbidden_user_action = NetworkAction::CreateCentre {
            centre_id: "dc-user-forbidden".into(),
        };
        let forbidden_user_at = signing_state.updated_at_unix() + 1;
        let forbidden_user_message = signing_state
            .admin_signing_message(
                expected_registry.sequence(),
                &managed_user_id,
                &forbidden_user_action,
                forbidden_user_at,
            )
            .expect("build ordinary user topology message");
        let forbidden_user_signature = managed_user.sign(&forbidden_user_message);
        let active_user_session_token = login_user("127.0.0.1:46201", &managed_user);
        let forbidden_user = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &serde_json::json!({
                "actor_awe_id": managed_user_id,
                "action": forbidden_user_action,
                "at_unix": forbidden_user_at,
                "signature": hex::encode(forbidden_user_signature)
            })
            .to_string(),
            &active_user_session_token,
        );
        assert!(
            forbidden_user.starts_with("HTTP/1.1 403 Forbidden")
                && forbidden_user.contains("session_actor_not_authorized"),
            "ordinary user changed network topology: {forbidden_user}"
        );

        let forbidden_telemetry = NetworkAction::SetNodeHealth {
            node_id: "node-0".into(),
            alive: false,
        };
        let forbidden_telemetry_at = signing_state.updated_at_unix() + 1;
        let forbidden_telemetry_message = signing_state
            .admin_signing_message(
                expected_registry.sequence(),
                &network_admin_id,
                &forbidden_telemetry,
                forbidden_telemetry_at,
            )
            .expect("build protected telemetry message");
        let forbidden_telemetry_signature = network_admin.sign(&forbidden_telemetry_message);
        let telemetry_denied = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &serde_json::json!({
                "actor_awe_id": network_admin_id,
                "action": forbidden_telemetry,
                "at_unix": forbidden_telemetry_at,
                "signature": hex::encode(forbidden_telemetry_signature)
            })
            .to_string(),
            &network_admin_session_token,
        );
        assert!(
            telemetry_denied.starts_with("HTTP/1.1 403 Forbidden")
                && telemetry_denied.contains("reserved for the founder or runtime telemetry"),
            "admin changed runtime telemetry: {telemetry_denied}"
        );

        let mut actions = Vec::new();
        for index in 0..6 {
            actions.push(NetworkAction::CreateCentre {
                centre_id: format!("dc-{index}"),
            });
        }
        for index in 0..6 {
            actions.push(NetworkAction::AddNode {
                centre_id: format!("dc-{index}"),
                node_id: format!("node-{index}"),
            });
        }
        actions.push(NetworkAction::ConnectCentres {
            left: "dc-0".into(),
            right: "dc-1".into(),
            mode: CentreLinkMode::FullMesh,
        });
        actions.push(NetworkAction::CreateDataGroup {
            group_id: "dg-0".into(),
            centre_ids: vec!["dc-0".into(), "dc-1".into(), "dc-2".into()],
        });
        actions.push(NetworkAction::CreateDataGroup {
            group_id: "dg-1".into(),
            centre_ids: vec!["dc-3".into(), "dc-4".into(), "dc-5".into()],
        });
        actions.push(NetworkAction::CreateCentreGroup {
            group_id: "cg-main".into(),
            group_ids: vec!["dg-0".into(), "dg-1".into()],
        });
        actions.push(NetworkAction::SetNodeHealth {
            node_id: "node-0".into(),
            alive: false,
        });
        actions.push(NetworkAction::SetNodeHealth {
            node_id: "node-0".into(),
            alive: true,
        });
        actions.push(NetworkAction::RemoveCentre {
            centre_id: "dc-admin-temporary".into(),
        });

        let mut first_signed_request: Option<(NetworkAction, u64, [u8; 64])> = None;
        for action in actions {
            let at_unix = signing_state
                .updated_at_unix()
                .checked_add(1)
                .expect("network mutation timestamp");
            let message = signing_state
                .signing_message(&action, at_unix)
                .expect("build founder signing message");
            let signature = founder_identity.sign(&message);
            if first_signed_request.is_none() {
                first_signed_request = Some((action.clone(), at_unix, signature));
            }
            let body = serde_json::json!({
                "action": action.clone(),
                "at_unix": at_unix,
                "signature": hex::encode(signature)
            })
            .to_string();
            let raw = post_bearer_raw(
                "127.0.0.1:46201",
                "/api/network/control",
                &body,
                &founder_session_token,
            );
            assert!(
                raw.starts_with("HTTP/1.1 200 OK"),
                "network mutation failed: {raw}"
            );
            let applied: serde_json::Value =
                serde_json::from_str(raw.split("\r\n\r\n").nth(1).unwrap_or(""))
                    .expect("network mutation response JSON");
            assert_eq!(applied["status"], "applied", "network mutation: {applied}");
            signing_state
                .apply_signed(&founder_identity, &action, at_unix, at_unix, &signature)
                .expect("mirror accepted network mutation");
        }

        let (replay_action, replay_time, replay_signature) =
            first_signed_request.expect("first signed network request");
        let replay_body = serde_json::json!({
            "action": replay_action,
            "at_unix": replay_time,
            "signature": hex::encode(replay_signature)
        })
        .to_string();
        let replay = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &replay_body,
            &founder_session_token,
        );
        assert!(
            replay.starts_with("HTTP/1.1 409 Conflict"),
            "stale replay was not rejected as a conflict: {replay}"
        );

        let forged_action = NetworkAction::CreateCentre {
            centre_id: "dc-forged".into(),
        };
        let forged_time = signing_state.updated_at_unix() + 1;
        let forged_message = signing_state
            .signing_message(&forged_action, forged_time)
            .expect("build forged action message");
        let impostor = Identity::generate(Username::new("smoke-impostor".to_string()).unwrap());
        let forged_signature = impostor.sign(&forged_message);
        let forged_body = serde_json::json!({
            "action": forged_action,
            "at_unix": forged_time,
            "signature": hex::encode(forged_signature)
        })
        .to_string();
        let forged = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &forged_body,
            &founder_session_token,
        );
        assert!(
            forged.starts_with("HTTP/1.1 403 Forbidden"),
            "forged mutation was not rejected: {forged}"
        );

        let remove_referenced_centre = NetworkAction::RemoveCentre {
            centre_id: "dc-0".into(),
        };
        let remove_time = signing_state.updated_at_unix() + 1;
        let remove_message = signing_state
            .signing_message(&remove_referenced_centre, remove_time)
            .expect("build dependency removal message");
        let remove_signature = founder_identity.sign(&remove_message);
        let remove_body = serde_json::json!({
            "action": remove_referenced_centre,
            "at_unix": remove_time,
            "signature": hex::encode(remove_signature)
        })
        .to_string();
        let blocked = post_bearer_raw(
            "127.0.0.1:46201",
            "/api/network/control",
            &remove_body,
            &founder_session_token,
        );
        assert!(
            blocked.starts_with("HTTP/1.1 409 Conflict"),
            "referenced centre removal was not blocked: {blocked}"
        );

        let control_status: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/network/topology"))
                .expect("network topology JSON");
        assert_eq!(
            control_status["sequence"].as_u64(),
            Some(signing_state.sequence())
        );
        assert_eq!(
            control_status["topology"]["centres"]
                .as_object()
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            control_status["topology"]["data_groups"]
                .as_object()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            control_status["topology"]["centre_groups"]
                .as_object()
                .unwrap()
                .len(),
            1
        );
        assert!(
            control_status["topology"]["centres"]["dc-0"]["nodes"]["node-0"]["peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|peer| peer == "node-1")
        );
        assert!(
            control_status["topology"]["centres"]["dc-1"]["nodes"]["node-1"]["peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|peer| peer == "node-0")
        );

        let persisted_control =
            network_control::load(&dirs[0].join("network-control.json"), &founder_identity)
                .expect("load founder-signed network snapshot");
        assert_eq!(persisted_control.sequence(), signing_state.sequence());
        assert_eq!(persisted_control, signing_state);

        // Live verifier transport between the three nodes: the founder
        // enrolls nodes 2 and 3 as usage verifiers by their public node
        // keys, opens a short attestation window for node 1's own
        // contribution, and the peers must observe the announcement,
        // deliver one signed report each over the verifier transport
        // stream and reach the consensus the resource economy settles
        // from.
        let status_json: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/status"))
                .expect("status JSON for verifier enrollment");
        let peer_keys: Vec<String> = status_json
            .get("peers")
            .and_then(|value| value.as_array())
            .expect("status peers")
            .iter()
            .filter_map(|peer| peer.get("public_key").and_then(|value| value.as_str()))
            .map(str::to_owned)
            .collect();
        assert_eq!(
            peer_keys.len(),
            2,
            "node 1 must see both peers with public keys: {status_json}"
        );
        for key in &peer_keys {
            let enrolled = post(
                "127.0.0.1:46201",
                "/api/founder/verifier/enroll",
                &serde_json::json!({ "public_key": key }).to_string(),
            );
            assert!(
                enrolled.contains(r#""status":"enrolled""#),
                "verifier enrollment failed: {enrolled}"
            );
        }
        // Trailing-slash form: the economy handler runs it, so
        // the immediate-announce gate must recognize it too (it
        // used to compare the raw target exactly and skip the
        // announce for this form). The window must still reach
        // the peers below.
        let window = post(
            "127.0.0.1:46201",
            "/api/founder/verifier/window/",
            r#"{"period_secs":10}"#,
        );
        assert!(
            window.contains(r#""status":"open""#),
            "attestation window open failed: {window}"
        );
        let window_json: serde_json::Value = serde_json::from_str(&window).expect("window JSON");
        let window_start = window_json
            .get("period_start_unix")
            .and_then(|value| value.as_u64())
            .expect("window period start");
        let consensus_deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let verifier_net: serde_json::Value =
                serde_json::from_str(&get("127.0.0.1:46201", "/api/verifier/net"))
                    .expect("verifier net JSON");
            let observed = verifier_net
                .get("windows")
                .and_then(|value| value.as_array())
                .expect("verifier net windows")
                .iter()
                .find(|window| {
                    window
                        .get("period_start_unix")
                        .and_then(|value| value.as_u64())
                        == Some(window_start)
                })
                .expect("the opened attestation window");
            let reported = observed
                .get("reports")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            if observed
                .get("has_consensus")
                .and_then(|value| value.as_bool())
                == Some(true)
                && reported == 2
            {
                break;
            }
            if Instant::now() >= consensus_deadline {
                panic!(
                    "peer verifiers did not reach consensus: {verifier_net}\n\
                     --- node 1 verifier transport diagnostics ---\n{}\n\
                     --- node 2 verifier transport diagnostics ---\n{}\n\
                     --- node 3 verifier transport diagnostics ---\n{}\n\
                     --- node 1 output tail ---\n{}\n\
                     --- node 2 output tail ---\n{}\n\
                     --- node 3 output tail ---\n{}",
                    node_log_verifier_lines(&node_logs[0], 30),
                    node_log_verifier_lines(&node_logs[1], 30),
                    node_log_verifier_lines(&node_logs[2], 30),
                    node_log_tail(&node_logs[0], 600),
                    node_log_tail(&node_logs[1], 600),
                    node_log_tail(&node_logs[2], 600),
                );
            }
            thread::sleep(Duration::from_millis(500));
        }

        // Live marketplace catalog sync between the nodes: node 2
        // lists a product on its own storefront and the listing must
        // reach node 1's network catalog over the marketplace sync
        // stream, with the seller's node address attached; node 2 then
        // delists the product and the next announcement cycle must
        // remove it from node 1's catalog. The catalog is discovery
        // data: no cross-node order is executed here.
        let listed = post(
            "127.0.0.1:46202",
            "/api/storefront/products",
            &serde_json::json!({
                "title": "AWE Marketplace Sync Theme",
                "description": "Listed on node 2, discovered on node 1",
                "kind": "digital",
                "category": "themes",
                "price_atoms": 250,
            })
            .to_string(),
        );
        assert!(
            listed.contains(r#""status":"listed""#),
            "node 2 product listing failed: {listed}"
        );
        let product_id: u64 = serde_json::from_str::<serde_json::Value>(&listed)
            .expect("listing JSON")
            .get("product_id")
            .and_then(|value| value.as_u64())
            .expect("listing product id");
        let sync_deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let catalog: serde_json::Value =
                serde_json::from_str(&get("127.0.0.1:46201", "/api/storefront/network"))
                    .expect("network catalog JSON");
            let found = catalog
                .get("listings")
                .and_then(|value| value.as_array())
                .map(|list| {
                    list.iter().any(|listing| {
                        listing.get("id").and_then(|value| value.as_u64()) == Some(product_id)
                            && listing
                                .get("seller_node_address")
                                .and_then(|value| value.as_str())
                                == Some("127.0.0.1:46202")
                    })
                })
                .unwrap_or(false);
            if found {
                break;
            }
            if Instant::now() >= sync_deadline {
                panic!(
                    "node 1 never saw node 2's listing in the network catalog: {catalog}\n\
                     --- node 1 output tail ---\n{}\n\
                     --- node 2 output tail ---\n{}",
                    node_log_tail(&node_logs[0], 600),
                    node_log_tail(&node_logs[1], 600),
                );
            }
            thread::sleep(Duration::from_millis(500));
        }
        // the honest notice keeps the network catalog from being
        // mistaken for an order route
        let catalog: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/storefront/network"))
                .expect("network catalog JSON");
        let notice = catalog
            .get("notice")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        assert!(
            notice.contains("not an order route"),
            "network catalog notice must state the discovery-only contract: {catalog}"
        );
        // node 2 delists the product and the next announcement cycle
        // must remove it from node 1's catalog
        let delisted = post(
            "127.0.0.1:46202",
            &format!("/api/storefront/products/{product_id}/deactivate"),
            "",
        );
        assert!(
            delisted.contains(r#""status":"deactivated""#),
            "node 2 product delisting failed: {delisted}"
        );
        let delist_deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let catalog: serde_json::Value =
                serde_json::from_str(&get("127.0.0.1:46201", "/api/storefront/network"))
                    .expect("network catalog JSON");
            let still_listed = catalog
                .get("listings")
                .and_then(|value| value.as_array())
                .map(|list| {
                    list.iter().any(|listing| {
                        listing.get("id").and_then(|value| value.as_u64()) == Some(product_id)
                    })
                })
                .unwrap_or(false);
            if !still_listed {
                break;
            }
            if Instant::now() >= delist_deadline {
                panic!(
                    "node 1 still sees the delisted product in the network catalog: {catalog}\n\
                     --- node 1 output tail ---\n{}\n\
                     --- node 2 output tail ---\n{}",
                    node_log_tail(&node_logs[0], 600),
                    node_log_tail(&node_logs[1], 600),
                );
            }
            thread::sleep(Duration::from_millis(500));
        }

        let payload = "AWEP2P-REAL-PRODUCT-SMOKE";
        let hex = payload
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let stored = post(
            "127.0.0.1:46201",
            "/api/storage/put",
            &format!(r#"{{"filename":"smoke.txt","data_hex":"{hex}"}}"#),
        );
        assert!(
            stored.contains(r#""status":"stored""#),
            "storage put: {stored}"
        );
        // A tiny object must be stored with the scaled 12-shard policy, not the
        // 1000-shard network ceiling. The API used to hardcode 1000 here, which
        // disagreed with the policy actually used to encode the shards.
        assert!(
            stored.contains(r#""shards":12"#),
            "small file must report 12 shards: {stored}"
        );
        assert!(
            !stored.contains(r#""shards":1000"#),
            "small file must not report the 1000-shard ceiling: {stored}"
        );
        let file_id = stored
            .split(r#""file_id":""#)
            .nth(1)
            .and_then(|x| x.split('"').next())
            .expect("file id");
        let downloaded = get(
            "127.0.0.1:46201",
            &format!("/api/storage/get?file_id={file_id}"),
        );
        assert!(
            downloaded.contains(r#""status":"reconstructed""#)
                && downloaded.contains(&format!(r#""data_hex":"{hex}""#)),
            "storage get: {downloaded}"
        );
        let _ = children[0].kill();
        let _ = children[0].wait();
        let (child, log) = spawn_node(&bin, &dirs[0], 46101, 46201);
        children[0] = child;
        node_logs[0] = log;
        wait_for_health("127.0.0.1:46201");
        let restarted_control: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/network/control"))
                .expect("restarted network control JSON");
        assert_eq!(
            restarted_control["sequence"].as_u64(),
            Some(signing_state.sequence())
        );
        assert_eq!(
            restarted_control["topology"]["centres"]
                .as_object()
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            restarted_control["topology"]["data_groups"]
                .as_object()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            restarted_control["topology"]["centre_groups"]
                .as_object()
                .unwrap()
                .len(),
            1
        );
        assert!(
            restarted_control["topology"]["centres"]["dc-0"]["nodes"]["node-0"]["peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|peer| peer == "node-1")
        );
        assert!(
            restarted_control["topology"]["centres"]["dc-1"]["nodes"]["node-1"]["peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|peer| peer == "node-0")
        );
        // the enrolled verifier roster is a founder-signed snapshot and
        // must survive the restart untouched
        let restarted_verifier_net: serde_json::Value =
            serde_json::from_str(&get("127.0.0.1:46201", "/api/verifier/net"))
                .expect("restarted verifier net JSON");
        assert_eq!(
            restarted_verifier_net
                .get("active_verifiers")
                .and_then(|value| value.as_u64()),
            Some(2),
            "the enrolled verifier roster must survive the restart: {restarted_verifier_net}"
        );
    }));

    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&root);
    result.expect("product smoke test failed");
}

#[test]
fn product_runtime_follower_uses_pinned_founder_snapshot_and_hot_reloads() {
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("awe-node binary"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "awenet-product-follower-refresh-{}-{nonce}",
        std::process::id()
    ));
    let data = root.join("data");
    fs::create_dir_all(&data).expect("create follower data directory");

    let founder = Identity::generate(Username::new("product-follower-founder").unwrap());
    let initial_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let mut control = NetworkControlPlane::new(&founder, initial_time);
    let initial_control = control.clone();
    let control_path = data.join("network-control.json");
    network_control::save(&control_path, &control, &founder)
        .expect("write Founder-signed follower snapshot");
    let user_registry_path = data.join("users.json");
    let initial_user_registry = UserRegistry::new(&founder, initial_time);
    user_registry::save(&user_registry_path, &initial_user_registry, &founder)
        .expect("write Founder-signed follower User Registry bootstrap snapshot");

    let transport_listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("reserve transport port");
    let ui_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve UI port");
    let transport_port = transport_listener.local_addr().unwrap().port();
    let ui_port = ui_listener.local_addr().unwrap().port();
    drop(transport_listener);
    drop(ui_listener);
    let ui_addr = format!("127.0.0.1:{ui_port}");
    let founder_public_key = hex::encode(founder.public.public_key);
    let (mut child, log) = spawn_node_with_env(
        &bin,
        &data,
        transport_port,
        ui_port,
        &[
            ("AWE_REQUIRE_ADMITTED_PEERS", "1"),
            (
                "AWE_NETWORK_FOUNDER_PUBLIC_KEY",
                founder_public_key.as_str(),
            ),
            ("AWE_NETWORK_ALLOW_CHECKPOINT_BOOTSTRAP", "1"),
            ("AWE_USER_REGISTRY_ALLOW_CHECKPOINT_BOOTSTRAP", "1"),
        ],
    );

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_health(&ui_addr);

        let status: serde_json::Value =
            serde_json::from_str(&get(&ui_addr, "/api/status")).expect("follower status JSON");
        assert_eq!(
            status["peer_admission_enforced"], true,
            "product runtime must install the admission policy: {status}"
        );

        let initial: serde_json::Value =
            serde_json::from_str(&get(&ui_addr, "/api/network/control"))
                .expect("initial follower control JSON");
        assert_eq!(initial["status"], "ok");
        let expected_founder_id = founder.public.awe_id.to_hex();
        assert_eq!(
            initial["founder_awe_id"].as_str(),
            Some(expected_founder_id.as_str()),
            "default product runtime must trust the configured Founder, not its local Node identity"
        );
        assert_eq!(initial["sequence"].as_u64(), Some(0));

        let action = NetworkAction::CreateCentre {
            centre_id: "dc-product-follower-refresh".into(),
        };
        let update_time = initial_time.saturating_add(1);
        let message = control
            .signing_message(&action, update_time)
            .expect("build Founder mutation message");
        control
            .apply_signed(
                &founder,
                &action,
                update_time,
                update_time,
                &founder.sign(&message),
            )
            .expect("apply Founder mutation");
        network_control::save(&control_path, &control, &founder)
            .expect("atomically publish updated Founder snapshot");

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let current: serde_json::Value =
                serde_json::from_str(&get(&ui_addr, "/api/network/control"))
                    .expect("refreshed follower control JSON");
            if current["sequence"].as_u64() == Some(1) {
                assert!(
                    current["topology"]["centres"]
                        .get("dc-product-follower-refresh")
                        .is_some(),
                    "refreshed topology must contain the new Data Centre: {current}"
                );
                break;
            }
            if Instant::now() >= deadline {
                panic!(
                    "product follower did not apply the newer Founder snapshot: {current}\nnode output:\n{}",
                    node_log_tail(&log, 1200)
                );
            }
            thread::sleep(Duration::from_millis(250));
        }

        let checkpoint_path = data.join("network-control.checkpoint.json");
        assert!(
            checkpoint_path.is_file(),
            "follower must persist its local rollback checkpoint"
        );

        // Simulate a restart after the follower has accepted sequence 1,
        // then replay the still-valid Founder-signed sequence-0 snapshot.
        let _ = child.kill();
        let _ = child.wait();
        network_control::save(&control_path, &initial_control, &founder)
            .expect("restore old but correctly signed Founder snapshot");
        let replay_transport_listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("reserve replay transport port");
        let replay_ui_listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("reserve replay UI port");
        let replay_transport_port = replay_transport_listener.local_addr().unwrap().port();
        let replay_ui_port = replay_ui_listener.local_addr().unwrap().port();
        drop(replay_transport_listener);
        drop(replay_ui_listener);
        let (replay_child, replay_log) = spawn_node_with_env(
            &bin,
            &data,
            replay_transport_port,
            replay_ui_port,
            &[
                ("AWE_REQUIRE_ADMITTED_PEERS", "1"),
                (
                    "AWE_NETWORK_FOUNDER_PUBLIC_KEY",
                    founder_public_key.as_str(),
                ),
            ],
        );
        child = replay_child;

        let replay_ui_addr = format!("127.0.0.1:{replay_ui_port}");
        wait_for_health(&replay_ui_addr);
        assert!(
            child
                .try_wait()
                .expect("poll replay follower process")
                .is_none(),
            "follower should remain alive in fail-closed bootstrap-pending mode"
        );

        let pending_topology = request_raw(
            &replay_ui_addr,
            &format!(
                "GET /api/network/control HTTP/1.1\r\nHost: {replay_ui_addr}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            pending_topology.starts_with("HTTP/1.1 503 Service Unavailable")
                && pending_topology.contains("network_control_bootstrap_pending"),
            "a stale local snapshot must never be served as active topology: {pending_topology}"
        );
        let pending_users = request_raw(
            &replay_ui_addr,
            &format!(
                "GET /api/users HTTP/1.1\r\nHost: {replay_ui_addr}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            pending_users.starts_with("HTTP/1.1 503 Service Unavailable")
                && pending_users.contains("network_control_bootstrap_pending"),
            "registry APIs must remain unavailable while the stale topology is being repaired: {pending_users}"
        );

        // Bootstrap pending must not mask method honesty: a wrong
        // method on a known gated route is the same 405 + Allow it
        // gets after bootstrap, and an unknown path under a gated
        // prefix is a plain 404 — neither is a bootstrap 503.
        for (request_line, allow) in [
            ("DELETE /api/network/topology", "GET"),
            ("DELETE /api/users", "GET"),
            ("GET /api/auth/login", "POST"),
        ] {
            let raw = request_raw(
                &replay_ui_addr,
                &format!(
                    "{request_line} HTTP/1.1\r\nHost: {replay_ui_addr}\r\nConnection: close\r\n\r\n"
                ),
            );
            assert!(
                raw.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "{request_line} while bootstrap pending must return 405, not 503: {raw}"
            );
            let header = format!("\r\nAllow: {allow}\r\n");
            assert!(
                raw.contains(&header),
                "{request_line} must carry {header:?}: {raw}"
            );
            assert!(
                !raw.contains("bootstrap_pending"),
                "{request_line} must not claim bootstrap pending: {raw}"
            );
        }
        let unknown_gated = request_raw(
            &replay_ui_addr,
            &format!(
                "GET /api/auth/nope HTTP/1.1\r\nHost: {replay_ui_addr}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            unknown_gated.starts_with("HTTP/1.1 404 Not Found")
                && !unknown_gated.contains("\r\nAllow:")
                && !unknown_gated.contains("bootstrap_pending"),
            "unknown path under a gated prefix must stay 404 while bootstrap pending: {unknown_gated}"
        );

        let checkpoint_payload: serde_json::Value = serde_json::from_slice(
            &fs::read(&checkpoint_path).expect("read preserved follower checkpoint"),
        )
        .expect("checkpoint envelope JSON");
        let checkpoint_payload: serde_json::Value = serde_json::from_str(
            checkpoint_payload["payload"]
                .as_str()
                .expect("checkpoint payload string"),
        )
        .expect("checkpoint payload JSON");
        assert_eq!(
            checkpoint_payload["sequence"].as_u64(),
            Some(1),
            "stale snapshot recovery must preserve the existing high-water checkpoint"
        );

        assert!(
            node_log_tail(&replay_log, 4000)
                .contains("waiting for a current durable Founder Network Control snapshot"),
            "follower must report that it is waiting for a current Founder snapshot; output: {}",
            node_log_tail(&replay_log, 4000)
        );
    }));

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);
    result.expect("product follower runtime refresh and restart rollback smoke test failed");
}

#[test]
fn product_runtime_local_founder_does_not_start_follower_checkpoint_refresh() {
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("awe-node binary"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "awenet-product-local-founder-checkpoint-{}-{nonce}",
        std::process::id()
    ));
    let data = root.join("data");
    fs::create_dir_all(&data).expect("create Founder data directory");

    let transport_listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("reserve transport port");
    let ui_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve UI port");
    let transport_port = transport_listener.local_addr().unwrap().port();
    let ui_port = ui_listener.local_addr().unwrap().port();
    drop(transport_listener);
    drop(ui_listener);
    let ui_addr = format!("127.0.0.1:{ui_port}");
    let (mut child, log) = spawn_node_with_env(
        &bin,
        &data,
        transport_port,
        ui_port,
        &[("AWE_REQUIRE_ADMITTED_PEERS", "1")],
    );

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_health(&ui_addr);
        let status: serde_json::Value =
            serde_json::from_str(&get(&ui_addr, "/api/status")).expect("Founder status JSON");
        assert_eq!(
            status["peer_admission_enforced"], true,
            "local Founder must still enforce admitted peers: {status}"
        );

        // Wait longer than one refresh interval. A local Founder owns and
        // mutates its in-memory control plane directly; it has no follower
        // checkpoint to reload, so no checkpoint error should be emitted.
        thread::sleep(Duration::from_secs(6));
        assert!(
            data.join("network-control.json").is_file(),
            "local Founder must initialize its signed network-control store"
        );
        assert!(
            !data.join("network-control.checkpoint.json").exists(),
            "local Founder must not enroll a follower rollback checkpoint"
        );
        let output = node_log_tail(&log, 4000);
        assert!(
            !output.contains("AWENET rejected network snapshot update"),
            "local Founder must not run the follower checkpoint refresh loop: {output}"
        );
        assert!(
            child
                .try_wait()
                .expect("poll local Founder process")
                .is_none(),
            "local Founder process must remain alive"
        );
    }));

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);
    result.expect("local Founder checkpoint-refresh smoke test failed");
}

#[test]
fn product_runtime_founder_pushes_network_control_over_encrypted_transport() {
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("awe-node binary"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "awenet-product-founder-sync-{}-{nonce}",
        std::process::id()
    ));
    let founder_data = root.join("founder");
    let follower_data = root.join("follower");
    fs::create_dir_all(&founder_data).expect("create Founder data directory");
    fs::create_dir_all(&follower_data).expect("create follower data directory");

    let founder = Identity::generate(Username::new("sync-founder").unwrap());
    let follower = Identity::generate(Username::new("sync-follower").unwrap());
    fs::write(
        founder_data.join("node.awesecret"),
        AweSecret::generate(&founder)
            .to_bytes()
            .expect("serialize Founder node secret"),
    )
    .expect("persist Founder node identity");
    fs::write(
        follower_data.join("node.awesecret"),
        AweSecret::generate(&follower)
            .to_bytes()
            .expect("serialize follower node secret"),
    )
    .expect("persist follower node identity");

    let initial_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let mut control = NetworkControlPlane::new(&founder, initial_time);

    let create_centre = NetworkAction::CreateCentre {
        centre_id: "dc-sync-primary".into(),
    };
    let create_at = initial_time.saturating_add(1);
    let create_message = control
        .signing_message(&create_centre, create_at)
        .expect("build initial Data Centre mutation");
    control
        .apply_signed(
            &founder,
            &create_centre,
            create_at,
            create_at,
            &founder.sign(&create_message),
        )
        .expect("create initial Data Centre");

    let admission_at = initial_time.saturating_add(2);
    let admission_sequence = control.next_sequence().expect("admission sequence");
    let proof = node_admission_message(
        control.founder_awe_id(),
        "dc-sync-primary",
        &follower.public.public_key,
        admission_sequence,
        admission_at,
    )
    .expect("build follower proof of possession");
    let admit_follower = NetworkAction::AdmitNode {
        centre_id: "dc-sync-primary".into(),
        public_key: follower.public.public_key,
        proof_signature: follower.sign(&proof),
    };
    let admission_message = control
        .signing_message(&admit_follower, admission_at)
        .expect("build Founder admission mutation");
    control
        .apply_signed(
            &founder,
            &admit_follower,
            admission_at,
            admission_at,
            &founder.sign(&admission_message),
        )
        .expect("admit follower into Founder topology");

    let founder_snapshot_path = founder_data.join("network-control.json");
    network_control::save(&founder_snapshot_path, &control, &founder)
        .expect("save initial Founder-signed topology");
    let founder_user_registry_path = founder_data.join("users.json");
    let initial_user_registry = UserRegistry::new(&founder, initial_time);
    user_registry::save(
        &founder_user_registry_path,
        &initial_user_registry,
        &founder,
    )
    .expect("write initial Founder-signed User Registry");

    let listeners: Vec<_> = (0..4)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("reserve local port"))
        .collect();
    let ports = listeners
        .iter()
        .map(|listener| listener.local_addr().expect("reserved address").port())
        .collect::<Vec<_>>();
    drop(listeners);
    let founder_transport = ports[0];
    let founder_ui_port = ports[1];
    let follower_transport = ports[2];
    let follower_ui_port = ports[3];
    let founder_ui = format!("127.0.0.1:{founder_ui_port}");
    let follower_ui = format!("127.0.0.1:{follower_ui_port}");
    let founder_public_key = hex::encode(founder.public.public_key);

    let (mut founder_child, founder_log) = spawn_node_with_env(
        &bin,
        &founder_data,
        founder_transport,
        founder_ui_port,
        &[("AWE_REQUIRE_ADMITTED_PEERS", "1")],
    );
    let (mut follower_child, follower_log) = spawn_node_with_env(
        &bin,
        &follower_data,
        follower_transport,
        follower_ui_port,
        &[
            ("AWE_REQUIRE_ADMITTED_PEERS", "1"),
            (
                "AWE_NETWORK_FOUNDER_PUBLIC_KEY",
                founder_public_key.as_str(),
            ),
        ],
    );

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_health(&founder_ui);
        wait_for_health(&follower_ui);
        assert!(
            !follower_data.join("users.json").exists(),
            "follower fixture must start without a pre-seeded User Registry"
        );
        assert!(
            !follower_data.join("network-control.json").exists(),
            "follower fixture must start without a pre-seeded Network Control snapshot"
        );
        let pending_users = request_raw(
            &follower_ui,
            &format!("GET /api/users HTTP/1.1\r\nHost: {follower_ui}\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            pending_users.starts_with("HTTP/1.1 503 Service Unavailable")
                && pending_users.contains("network_control_bootstrap_pending"),
            "follower user APIs must remain unavailable until the pinned Founder Network Control snapshot is applied: {pending_users}"
        );
        let pending_topology = request_raw(
            &follower_ui,
            &format!("GET /api/network/control HTTP/1.1\r\nHost: {follower_ui}\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            pending_topology.starts_with("HTTP/1.1 503 Service Unavailable")
                && pending_topology.contains("network_control_bootstrap_pending"),
            "topology APIs must fail closed until the pinned Founder Network Control snapshot is applied: {pending_topology}"
        );
        let pending_login = post_raw(
            &follower_ui,
            "/api/auth/challenge",
            &serde_json::json!({"awe_id": follower.public.awe_id.to_hex()}).to_string(),
        );
        assert!(
            pending_login.starts_with("HTTP/1.1 503 Service Unavailable"),
            "AWEID login must remain unavailable until the Founder registry is verified: {pending_login}"
        );
        let founder_token = login_user(&founder_ui, &founder);

        let connect_response = post(
            &follower_ui,
            "/api/connect",
            &format!("address=127.0.0.1:{founder_transport}"),
        );
        assert!(
            connect_response.contains("connecting"),
            "follower could not start the authenticated Founder connection: {connect_response}"
        );

        let follower_id = follower.public.awe_id.to_hex();
        let peer_deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let status: serde_json::Value = serde_json::from_str(&get(&founder_ui, "/api/status"))
                .expect("Founder status JSON");
            let has_follower = status["peers"].as_array().is_some_and(|peers| {
                peers
                    .iter()
                    .any(|peer| peer["awe_id"].as_str() == Some(follower_id.as_str()))
            });
            if has_follower {
                break;
            }
            if Instant::now() >= peer_deadline {
                panic!(
                    "Founder did not observe the admitted follower; status={status}\nFounder log:\n{}\nFollower log:\n{}",
                    node_log_tail(&founder_log, 2000),
                    node_log_tail(&follower_log, 2000)
                );
            }
            thread::sleep(Duration::from_millis(100));
        }

        let network_bootstrap_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let response = request_raw(
                &follower_ui,
                &format!(
                    "GET /api/network/control HTTP/1.1\r\nHost: {follower_ui}\r\nConnection: close\r\n\r\n"
                ),
            );
            if response.starts_with("HTTP/1.1 200 OK") {
                let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
                let topology: serde_json::Value =
                    serde_json::from_str(body).expect("bootstrapped follower Network Control JSON");
                assert_eq!(topology["founder_awe_id"], founder.public.awe_id.to_hex());
                assert!(
                    topology["sequence"].as_u64().is_some_and(|sequence| sequence >= 2),
                    "Founder snapshot must include the initial Data Centre and follower admission: {topology}"
                );
                assert!(
                    topology["topology"]["centres"]
                        .get("dc-sync-primary")
                        .is_some(),
                    "Founder-signed topology must contain the admitted Data Centre: {topology}"
                );
                break;
            }
            assert!(
                response.starts_with("HTTP/1.1 503 Service Unavailable")
                    && response.contains("network_control_bootstrap_pending"),
                "unexpected response while waiting for first Founder Network Control snapshot: {response}"
            );
            if Instant::now() >= network_bootstrap_deadline {
                panic!(
                    "follower did not bootstrap Network Control over P2P\nFounder log:\n{}\nFollower log:\n{}",
                    node_log_tail(&founder_log, 4000),
                    node_log_tail(&follower_log, 4000)
                );
            }
            thread::sleep(Duration::from_millis(150));
        }

        let follower_control_path = follower_data.join("network-control.json");
        let follower_control_checkpoint_path =
            follower_data.join("network-control.checkpoint.json");
        let follower_control_marker_path =
            follower_control_checkpoint_path.with_extension("bootstrap.json");
        assert!(
            follower_control_path.is_file()
                && follower_control_checkpoint_path.is_file()
                && follower_control_marker_path.is_file(),
            "first P2P Network Control bootstrap must persist the snapshot and both local anti-rollback anchors"
        );
        let follower_control = network_control::load_verified_with_checkpoint(
            &follower_control_path,
            &follower_control_checkpoint_path,
            &founder.public.public_key,
            &follower,
            false,
        )
        .expect("verify persisted follower Network Control snapshot and anchors");
        assert!(follower_control.is_node_admitted(
            &follower.public.awe_id.to_hex(),
            &follower.public.public_key
        ));

        let registry_bootstrap_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let response = request_raw(
                &follower_ui,
                &format!(
                    "GET /api/users HTTP/1.1\r\nHost: {follower_ui}\r\nConnection: close\r\n\r\n"
                ),
            );
            if response.starts_with("HTTP/1.1 200 OK") {
                let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
                let registry: serde_json::Value =
                    serde_json::from_str(body).expect("bootstrapped follower User Registry JSON");
                assert_eq!(registry["founder_awe_id"], founder.public.awe_id.to_hex());
                assert_eq!(registry["sequence"].as_u64(), Some(1));
                break;
            }
            assert!(
                response.starts_with("HTTP/1.1 503 Service Unavailable"),
                "unexpected response while waiting for first Founder User Registry snapshot: {response}"
            );
            if Instant::now() >= registry_bootstrap_deadline {
                panic!(
                    "follower did not bootstrap its first User Registry over P2P\nFounder log:\n{}\nFollower log:\n{}",
                    node_log_tail(&founder_log, 4000),
                    node_log_tail(&follower_log, 4000)
                );
            }
            thread::sleep(Duration::from_millis(150));
        }
        assert!(
            follower_data.join("users.checkpoint.json").is_file()
                && follower_data
                    .join("users.checkpoint.bootstrap.json")
                    .is_file(),
            "first P2P bootstrap must persist both local anti-rollback anchors"
        );

        let action = NetworkAction::CreateCentre {
            centre_id: "dc-auto-sync-target".into(),
        };
        // The fixture's initial admission is deliberately timestamped at
        // initial_time + 2; do not sign a follow-up mutation before that commit.
        // Runtime peer telemetry may have advanced the live Founder control
        // timestamp after this fixture was created. Read the actual product
        // state and sign slightly ahead of its server clock (within the
        // control plane's bounded future-skew allowance) so the test exercises
        // replication rather than racing a background telemetry mutation.
        let founder_before_mutation: serde_json::Value =
            serde_json::from_str(&get(&founder_ui, "/api/network/control"))
                .expect("Founder network-control state before mutation");
        let server_time = founder_before_mutation["server_time_unix"]
            .as_u64()
            .expect("Founder server time");
        let live_snapshot_bytes =
            fs::read(&founder_snapshot_path).expect("read live Founder snapshot");
        let live_control = network_control::load_verified_snapshot_bytes(
            &live_snapshot_bytes,
            &founder.public.public_key,
        )
        .expect("verify live Founder snapshot")
        .control()
        .clone();
        assert_eq!(
            founder_before_mutation["sequence"].as_u64(),
            Some(live_control.sequence()),
            "Founder API and durable signed snapshot must agree on sequence"
        );
        assert_eq!(
            founder_before_mutation["updated_at_unix"].as_u64(),
            Some(live_control.updated_at_unix()),
            "Founder API and durable signed snapshot must agree on timestamp"
        );
        let update_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs()
            .max(live_control.updated_at_unix().saturating_add(1))
            .max(server_time.saturating_add(2));
        let mutation_message = live_control
            .signing_message(&action, update_at)
            .expect("build live Founder mutation");
        let response = post_bearer(
            &founder_ui,
            "/api/network/control",
            &serde_json::json!({
                "action": action,
                "at_unix": update_at,
                "signature": hex::encode(founder.sign(&mutation_message))
            })
            .to_string(),
            &founder_token,
        );
        let applied: serde_json::Value =
            serde_json::from_str(&response).expect("Founder mutation response JSON");
        assert_eq!(
            applied["status"].as_str(),
            Some("applied"),
            "Founder mutation failed: {applied}"
        );
        let expected_sequence = applied["sequence"]
            .as_u64()
            .expect("Founder mutation sequence");

        let sync_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let current: serde_json::Value =
                serde_json::from_str(&get(&follower_ui, "/api/network/control"))
                    .expect("follower network-control JSON");
            if current["sequence"].as_u64() == Some(expected_sequence)
                && current["topology"]["centres"]
                    .get("dc-auto-sync-target")
                    .is_some()
            {
                break;
            }
            if Instant::now() >= sync_deadline {
                panic!(
                    "follower did not receive and apply the Founder snapshot: {current}\nFounder log:\n{}\nFollower log:\n{}",
                    node_log_tail(&founder_log, 4000),
                    node_log_tail(&follower_log, 4000)
                );
            }
            thread::sleep(Duration::from_millis(150));
        }

        let checkpoint_path = follower_data.join("network-control.checkpoint.json");
        let marker_path = checkpoint_path.with_extension("bootstrap.json");
        let checkpoint: serde_json::Value =
            serde_json::from_slice(&fs::read(&checkpoint_path).expect("read follower checkpoint"))
                .expect("checkpoint envelope JSON");
        let checkpoint_payload: serde_json::Value = serde_json::from_str(
            checkpoint["payload"]
                .as_str()
                .expect("checkpoint payload string"),
        )
        .expect("checkpoint payload JSON");
        let marker: serde_json::Value =
            serde_json::from_slice(&fs::read(&marker_path).expect("read follower marker"))
                .expect("marker envelope JSON");
        let marker_payload: serde_json::Value =
            serde_json::from_str(marker["payload"].as_str().expect("marker payload string"))
                .expect("marker payload JSON");
        assert_eq!(
            checkpoint_payload["sequence"].as_u64(),
            Some(expected_sequence)
        );
        assert_eq!(marker_payload["sequence"].as_u64(), Some(expected_sequence));

        let ack_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < ack_deadline
            && !node_log_tail(&founder_log, 4000)
                .contains("received network snapshot acknowledgement")
        {
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            node_log_tail(&founder_log, 4000).contains("received network snapshot acknowledgement"),
            "Founder did not observe the follower's application acknowledgement:\n{}",
            node_log_tail(&founder_log, 4000)
        );

        // A Founder-owned User Registry mutation must replicate over stream
        // 205, become visible through the follower's live API, and be ACKed.
        let replicated_user =
            Identity::generate(Username::new("replicated-user".to_string()).unwrap());
        let replicated_registration_message = UserRegistry::registration_message(
            "replicated-user",
            &replicated_user.public.public_key,
        );
        let replicated_registration_signature =
            replicated_user.sign(&replicated_registration_message);
        let registration_response = post(
            &founder_ui,
            "/api/users/register",
            &serde_json::json!({
                "username": "replicated-user",
                "public_key": hex::encode(replicated_user.public.public_key),
                "signature": hex::encode(replicated_registration_signature)
            })
            .to_string(),
        );
        let registration: serde_json::Value = serde_json::from_str(&registration_response)
            .expect("Founder User Registry registration JSON");
        assert_eq!(
            registration["status"].as_str(),
            Some("created"),
            "Founder could not register the replication test AWEID: {registration}"
        );
        let expected_registry_sequence = registration["sequence"]
            .as_u64()
            .expect("Founder User Registry sequence");
        let replicated_user_id = replicated_user.public.awe_id.to_hex();

        let registry_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let follower_registry: serde_json::Value =
                serde_json::from_str(&get(&follower_ui, "/api/users"))
                    .expect("follower live User Registry JSON");
            let has_replicated_user = follower_registry["users"].as_array().is_some_and(|users| {
                users
                    .iter()
                    .any(|user| user["awe_id"].as_str() == Some(replicated_user_id.as_str()))
            });
            if follower_registry["sequence"].as_u64() == Some(expected_registry_sequence)
                && has_replicated_user
            {
                break;
            }
            if Instant::now() >= registry_deadline {
                panic!(
                    "follower did not apply Founder User Registry sequence {expected_registry_sequence}: {follower_registry}\nFounder log:\n{}\nFollower log:\n{}",
                    node_log_tail(&founder_log, 4000),
                    node_log_tail(&follower_log, 4000)
                );
            }
            thread::sleep(Duration::from_millis(150));
        }

        let follower_snapshot_path = follower_data.join("users.json");
        let follower_snapshot_bytes =
            fs::read(&follower_snapshot_path).expect("read persisted follower User Registry");
        let persisted_registry = user_registry::load_verified_bytes(
            &follower_snapshot_bytes,
            &founder.public.public_key,
        )
        .expect("verify persisted follower User Registry");
        assert_eq!(
            persisted_registry.sequence(),
            expected_registry_sequence,
            "the follower must persist the accepted Founder-signed registry sequence"
        );
        assert!(
            persisted_registry.get(&replicated_user_id).is_some(),
            "the follower's durable registry snapshot must contain the replicated AWEID"
        );

        let follower_only_user =
            Identity::generate(Username::new("follower-only-user".to_string()).unwrap());
        let follower_only_message = UserRegistry::registration_message(
            "follower-only-user",
            &follower_only_user.public.public_key,
        );
        let follower_only_response = post_raw(
            &follower_ui,
            "/api/users/register",
            &serde_json::json!({
                "username": "follower-only-user",
                "public_key": hex::encode(follower_only_user.public.public_key),
                "signature": hex::encode(follower_only_user.sign(&follower_only_message))
            })
            .to_string(),
        );
        assert!(
            follower_only_response.starts_with("HTTP/1.1 403 Forbidden"),
            "follower must reject local Founder-owned User Registry mutations: {follower_only_response}"
        );

        let registry_ack_deadline = Instant::now() + Duration::from_secs(10);
        let expected_ack_fragment =
            format!("received User Registry acknowledgement from {} for sequence {expected_registry_sequence}", follower.public.awe_id.to_hex());
        while Instant::now() < registry_ack_deadline
            && !node_log_tail(&founder_log, 6000).contains(&expected_ack_fragment)
        {
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            node_log_tail(&founder_log, 6000).contains(&expected_ack_fragment),
            "Founder did not observe the follower's User Registry application ACK for sequence {expected_registry_sequence}:\n{}",
            node_log_tail(&founder_log, 6000)
        );

        // A session created on the follower must be revoked by a Founder-signed
        // account status change after the new registry snapshot arrives over P2P.
        // Re-activation advances the account sequence again and must not revive
        // the old bearer token.
        let follower_session_token = login_user(&follower_ui, &replicated_user);
        let follower_session_before =
            get_bearer_raw(&follower_ui, "/api/auth/session", &follower_session_token);
        assert!(
            follower_session_before.starts_with("HTTP/1.1 200 OK"),
            "the newly replicated user must be able to establish a follower session: {follower_session_before}"
        );

        let founder_registry = user_registry::load(&founder_user_registry_path, &founder)
            .expect("load current Founder registry before remote session revocation");
        let replicated_account = founder_registry
            .get(&replicated_user_id)
            .expect("replicated account in Founder registry");
        let suspended_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs()
            .max(replicated_account.updated_at_unix.saturating_add(1));
        let suspended_message = founder_registry
            .status_change_message(&replicated_user_id, UserStatus::Suspended, suspended_at)
            .expect("build Founder-signed remote suspension");
        let suspended_signature = founder.sign(&suspended_message);
        let suspended_response = post_bearer(
            &founder_ui,
            "/api/admin/users/status",
            &serde_json::json!({
                "awe_id": replicated_user_id,
                "status": "suspended",
                "at_unix": suspended_at,
                "signature": hex::encode(suspended_signature)
            })
            .to_string(),
            &founder_token,
        );
        let suspended: serde_json::Value =
            serde_json::from_str(&suspended_response).expect("Founder suspension response JSON");
        assert_eq!(
            suspended["status"].as_str(),
            Some("updated"),
            "Founder could not suspend the replicated user: {suspended}"
        );
        let suspended_sequence = suspended["sequence"]
            .as_u64()
            .expect("Founder suspension registry sequence");

        let suspended_sync_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let follower_registry: serde_json::Value =
                serde_json::from_str(&get(&follower_ui, "/api/users"))
                    .expect("follower registry after Founder suspension");
            let replicated_account = follower_registry["users"].as_array().and_then(|users| {
                users
                    .iter()
                    .find(|user| user["awe_id"].as_str() == Some(replicated_user_id.as_str()))
            });
            if follower_registry["sequence"].as_u64() == Some(suspended_sequence)
                && replicated_account
                    .is_some_and(|account| account["status"].as_str() == Some("suspended"))
            {
                break;
            }
            if Instant::now() >= suspended_sync_deadline {
                panic!(
                    "follower did not apply the Founder-signed suspension at sequence {suspended_sequence}: {follower_registry}\nFounder log:\n{}\nFollower log:\n{}",
                    node_log_tail(&founder_log, 5000),
                    node_log_tail(&follower_log, 5000)
                );
            }
            thread::sleep(Duration::from_millis(150));
        }

        let suspended_snapshot_bytes =
            fs::read(&follower_snapshot_path).expect("read suspended follower User Registry");
        let suspended_snapshot = user_registry::load_verified_bytes(
            &suspended_snapshot_bytes,
            &founder.public.public_key,
        )
        .expect("verify durable suspended follower User Registry");
        assert_eq!(suspended_snapshot.sequence(), suspended_sequence);
        assert_eq!(
            suspended_snapshot
                .get(&replicated_user_id)
                .map(|account| account.status),
            Some(UserStatus::Suspended),
            "the follower must durably persist the suspended account before its API state is trusted"
        );

        let suspended_ack_deadline = Instant::now() + Duration::from_secs(10);
        let expected_suspended_ack = format!(
            "received User Registry acknowledgement from {} for sequence {suspended_sequence}",
            follower.public.awe_id.to_hex()
        );
        while Instant::now() < suspended_ack_deadline
            && !node_log_tail(&founder_log, 6000).contains(&expected_suspended_ack)
        {
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            node_log_tail(&founder_log, 6000).contains(&expected_suspended_ack),
            "Founder did not observe the follower's application ACK for suspended registry sequence {suspended_sequence}:\n{}",
            node_log_tail(&founder_log, 6000)
        );

        let suspended_follower_session =
            get_bearer_raw(&follower_ui, "/api/auth/session", &follower_session_token);
        assert!(
            suspended_follower_session.starts_with("HTTP/1.1 401 Unauthorized"),
            "a replicated suspension must immediately invalidate the follower's existing session: {suspended_follower_session}"
        );

        let founder_registry = user_registry::load(&founder_user_registry_path, &founder)
            .expect("reload Founder registry before reactivation");
        let replicated_account = founder_registry
            .get(&replicated_user_id)
            .expect("suspended account in Founder registry");
        let reactivated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs()
            .max(replicated_account.updated_at_unix.saturating_add(1));
        let reactivated_message = founder_registry
            .status_change_message(&replicated_user_id, UserStatus::Active, reactivated_at)
            .expect("build Founder-signed remote reactivation");
        let reactivated_signature = founder.sign(&reactivated_message);
        let reactivated_response = post_bearer(
            &founder_ui,
            "/api/admin/users/status",
            &serde_json::json!({
                "awe_id": replicated_user_id,
                "status": "active",
                "at_unix": reactivated_at,
                "signature": hex::encode(reactivated_signature)
            })
            .to_string(),
            &founder_token,
        );
        let reactivated: serde_json::Value = serde_json::from_str(&reactivated_response)
            .expect("Founder reactivation response JSON");
        assert_eq!(
            reactivated["status"].as_str(),
            Some("updated"),
            "Founder could not reactivate the replicated user: {reactivated}"
        );
        let reactivated_sequence = reactivated["sequence"]
            .as_u64()
            .expect("Founder reactivation registry sequence");

        let reactivated_sync_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let follower_registry: serde_json::Value =
                serde_json::from_str(&get(&follower_ui, "/api/users"))
                    .expect("follower registry after Founder reactivation");
            let replicated_account = follower_registry["users"].as_array().and_then(|users| {
                users
                    .iter()
                    .find(|user| user["awe_id"].as_str() == Some(replicated_user_id.as_str()))
            });
            if follower_registry["sequence"].as_u64() == Some(reactivated_sequence)
                && replicated_account
                    .is_some_and(|account| account["status"].as_str() == Some("active"))
            {
                break;
            }
            if Instant::now() >= reactivated_sync_deadline {
                panic!(
                    "follower did not apply the Founder-signed reactivation at sequence {reactivated_sequence}: {follower_registry}\nFounder log:\n{}\nFollower log:\n{}",
                    node_log_tail(&founder_log, 5000),
                    node_log_tail(&follower_log, 5000)
                );
            }
            thread::sleep(Duration::from_millis(150));
        }

        let reactivated_snapshot_bytes =
            fs::read(&follower_snapshot_path).expect("read reactivated follower User Registry");
        let reactivated_snapshot = user_registry::load_verified_bytes(
            &reactivated_snapshot_bytes,
            &founder.public.public_key,
        )
        .expect("verify durable reactivated follower User Registry");
        assert_eq!(reactivated_snapshot.sequence(), reactivated_sequence);
        assert_eq!(
            reactivated_snapshot
                .get(&replicated_user_id)
                .map(|account| account.status),
            Some(UserStatus::Active),
            "the follower must durably persist the reactivated account"
        );

        let reactivated_ack_deadline = Instant::now() + Duration::from_secs(10);
        let expected_reactivated_ack = format!(
            "received User Registry acknowledgement from {} for sequence {reactivated_sequence}",
            follower.public.awe_id.to_hex()
        );
        while Instant::now() < reactivated_ack_deadline
            && !node_log_tail(&founder_log, 6000).contains(&expected_reactivated_ack)
        {
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            node_log_tail(&founder_log, 6000).contains(&expected_reactivated_ack),
            "Founder did not observe the follower's application ACK for reactivated registry sequence {reactivated_sequence}:\n{}",
            node_log_tail(&founder_log, 6000)
        );

        let stale_follower_session =
            get_bearer_raw(&follower_ui, "/api/auth/session", &follower_session_token);
        assert!(
            stale_follower_session.starts_with("HTTP/1.1 401 Unauthorized"),
            "reactivation must not revive a session issued before the account sequence changed: {stale_follower_session}"
        );
        let renewed_follower_session_token = login_user(&follower_ui, &replicated_user);
        let renewed_follower_session = get_bearer_raw(
            &follower_ui,
            "/api/auth/session",
            &renewed_follower_session_token,
        );
        assert!(
            renewed_follower_session.starts_with("HTTP/1.1 200 OK"),
            "a reactivated account must be able to establish a fresh follower session: {renewed_follower_session}"
        );

        assert_eq!(control.founder_awe_id(), founder.public.awe_id.to_hex());
    }));

    let _ = founder_child.kill();
    let _ = founder_child.wait();
    let _ = follower_child.kill();
    let _ = follower_child.wait();
    let _ = fs::remove_dir_all(&root);
    result.expect("Founder-to-follower encrypted network-control sync smoke test failed");
}

fn reserve_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve loopback port");
    let port = listener.local_addr().expect("reserved address").port();
    drop(listener);
    port
}

/// Remote-only recovery evidence (loopback only; no WAN/NAT claim):
/// node 1 uploads a file through the real `/api/storage/put` API, which
/// must place every shard on both peers with validated durable ACKs.
/// Node 1 is then killed and its local shard objects are wiped (only the
/// owner manifest and node identity survive, as on a restored device).
/// After restart and reconnect, `/api/storage/get` can only reconstruct
/// the file by fetching shards from the remote peers: zero of the file's
/// shard objects exist locally before the get.
#[test]
fn three_node_remote_only_storage_recovery() {
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "awenet-remote-recovery-{}-{nonce}",
        std::process::id()
    ));
    let dirs = [root.join("n1"), root.join("n2"), root.join("n3")];
    for dir in &dirs {
        fs::create_dir_all(dir).expect("create data dir");
    }
    let listen_ports = [
        reserve_loopback_port(),
        reserve_loopback_port(),
        reserve_loopback_port(),
    ];
    let ui_ports = [
        reserve_loopback_port(),
        reserve_loopback_port(),
        reserve_loopback_port(),
    ];
    let ui = |index: usize| format!("127.0.0.1:{}", ui_ports[index]);

    let mut children = Vec::new();
    let mut node_logs = Vec::new();
    for index in 0..3 {
        let (child, log) = spawn_node(&bin, &dirs[index], listen_ports[index], ui_ports[index]);
        children.push(child);
        node_logs.push(log);
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for index in 0..3 {
            wait_for_health(&ui(index));
        }
        let connect_peers = |children_logs: &[NodeLog]| {
            for peer in [1usize, 2] {
                let response = post(
                    &ui(0),
                    &format!("/api/connect?address=127.0.0.1%3A{}", listen_ports[peer]),
                    "{}",
                );
                assert!(
                    response.contains(r#""status":"connecting""#),
                    "connect node1 -> node{}: {response}",
                    peer + 1
                );
            }
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let status = get(&ui(0), "/api/status");
                if status.contains(r#""active_connections":2"#) {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "node1 did not reach 2 active connections: {status}\n--- node1 log ---\n{}",
                    node_log_tail(&children_logs[0], 600)
                );
                thread::sleep(Duration::from_millis(200));
            }
        };
        connect_peers(&node_logs);

        // Deterministic 4 KiB payload (not a repeated byte, so shard
        // contents and hashes are all distinct).
        let payload: Vec<u8> = (0..4096u32)
            .map(|i| ((i * 31 + i / 7 + 13) % 251) as u8)
            .collect();
        let data_hex = payload
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let stored: serde_json::Value = serde_json::from_str(&post(
            &ui(0),
            "/api/storage/put",
            &format!(r#"{{"filename":"recovery.bin","data_hex":"{data_hex}"}}"#),
        ))
        .expect("storage put JSON");
        assert_eq!(stored["status"], "stored", "storage put: {stored}");
        assert_eq!(stored["shards"], 12, "storage put: {stored}");
        // With exactly three nodes and three replicas per shard, every
        // shard is placed on every node: 12 local + 24 remote placements,
        // each remote one backed by a validated durable ACK.
        assert_eq!(stored["stored_local"], 12, "storage put: {stored}");
        assert_eq!(stored["confirmed_remote"], 24, "storage put: {stored}");
        assert_eq!(stored["unconfirmed_remote"], 0, "storage put: {stored}");
        let file_id = stored["file_id"]
            .as_str()
            .expect("file_id in storage put response")
            .to_string();

        // The peers really hold the shard objects on disk, under the exact
        // content hashes recorded in node 1's manifest.
        let manifest: serde_json::Value = serde_json::from_slice(
            &fs::read(
                dirs[0]
                    .join("storage")
                    .join("manifests")
                    .join(format!("{file_id}.json")),
            )
            .expect("read node1 manifest"),
        )
        .expect("manifest JSON");
        let shard_hashes: Vec<String> = manifest["shard_hashes"]
            .as_array()
            .expect("manifest shard_hashes")
            .iter()
            .map(|h| h.as_str().expect("shard hash string").to_string())
            .collect();
        assert_eq!(shard_hashes.len(), 12);
        let data_shards = manifest["data_shards"].as_u64().expect("data_shards") as usize;
        for peer in [1usize, 2] {
            for hash in &shard_hashes {
                assert!(
                    dirs[peer]
                        .join("storage")
                        .join("objects")
                        .join(hash)
                        .is_file(),
                    "node{} must durably hold shard {hash}",
                    peer + 1
                );
            }
        }

        // Kill the source and wipe every local shard object. Only the
        // manifest (owner metadata) and node identity remain.
        children[0].kill().expect("kill node1");
        children[0].wait().expect("wait node1");
        fs::remove_dir_all(dirs[0].join("storage").join("objects"))
            .expect("wipe node1 shard objects");
        for hash in &shard_hashes {
            assert!(
                !dirs[0].join("storage").join("objects").join(hash).exists(),
                "node1 shard {hash} must be gone before recovery"
            );
        }

        // Restart node 1 on the same data dir and reconnect to the peers
        // that hold the shards.
        let (child, log) = spawn_node(&bin, &dirs[0], listen_ports[0], ui_ports[0]);
        children[0] = child;
        node_logs[0] = log;
        wait_for_health(&ui(0));
        for hash in &shard_hashes {
            assert!(
                !dirs[0].join("storage").join("objects").join(hash).exists(),
                "restarted node1 must still hold zero shards of the file"
            );
        }
        connect_peers(&node_logs);

        // Reconstruction is only possible from remote shards now.
        let deadline = Instant::now() + Duration::from_secs(60);
        let recovered = loop {
            let last = get(&ui(0), &format!("/api/storage/get?file_id={file_id}"));
            if last.contains(r#""status":"reconstructed""#) {
                break last.clone();
            }
            assert!(
                Instant::now() < deadline,
                "remote-only recovery did not reconstruct within 60s; last response: {last}\n\
                 --- node1 log ---\n{}\n--- node2 log ---\n{}\n--- node3 log ---\n{}",
                node_log_tail(&node_logs[0], 600),
                node_log_tail(&node_logs[1], 600),
                node_log_tail(&node_logs[2], 600),
            );
            thread::sleep(Duration::from_millis(500));
        };
        let recovered: serde_json::Value =
            serde_json::from_str(&recovered).expect("storage get JSON");
        assert_eq!(
            recovered["data_hex"].as_str().expect("recovered data_hex"),
            data_hex,
            "recovered bytes must equal the uploaded payload"
        );
        // Evidence the bytes came from peers: at least `data_shards` of
        // the file's shard objects were fetched and stored locally by
        // the get, although none existed before it.
        let fetched = shard_hashes
            .iter()
            .filter(|hash| dirs[0].join("storage").join("objects").join(hash).is_file())
            .count();
        assert!(
            fetched >= data_shards,
            "expected at least {data_shards} shards fetched from peers, found {fetched}"
        );
    }));

    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&root);
    result.expect("remote-only storage recovery test failed");
}

#[test]
fn manifest_replication_ack_round_trip() {
    // Live proof of manifest auto-replication + ACK protocol (three
    // nodes, because storage put requires three distinct storage
    // nodes): node 1 stores a file and must auto-replicate the manifest
    // to both remote placement nodes, reporting confirmed:true only via
    // each peer's import ACK bound to the exact manifest bytes. A later
    // explicit replication must confirm as "already_present" and never
    // overwrite the imported copy.
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "awenet-manifest-ack-{}-{nonce}",
        std::process::id()
    ));
    let dirs = [root.join("n1"), root.join("n2"), root.join("n3")];
    for dir in &dirs {
        fs::create_dir_all(dir).expect("create data dir");
    }
    let listen_ports = [
        reserve_loopback_port(),
        reserve_loopback_port(),
        reserve_loopback_port(),
    ];
    let ui_ports = [
        reserve_loopback_port(),
        reserve_loopback_port(),
        reserve_loopback_port(),
    ];
    let ui = |index: usize| format!("127.0.0.1:{}", ui_ports[index]);

    let mut children = Vec::new();
    let mut node_logs = Vec::new();
    for index in 0..3 {
        let (child, log) = spawn_node(&bin, &dirs[index], listen_ports[index], ui_ports[index]);
        children.push(child);
        node_logs.push(log);
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for index in 0..3 {
            wait_for_health(&ui(index));
        }
        for peer in [1usize, 2] {
            let response = post(
                &ui(0),
                &format!("/api/connect?address=127.0.0.1%3A{}", listen_ports[peer]),
                "{}",
            );
            assert!(
                response.contains(r#""status":"connecting""#),
                "connect node1 -> node{}: {response}",
                peer + 1
            );
        }
        // Wait until node 1 knows node 2 as a peer with an active
        // connection; capture node 2's awe_id for the replicate call.
        let deadline = Instant::now() + Duration::from_secs(20);
        let peer_id = loop {
            let status: serde_json::Value =
                serde_json::from_str(&get(&ui(0), "/api/status")).expect("status JSON");
            let node2_addr = format!("127.0.0.1:{}", listen_ports[1]);
            let peer = status["peers"].as_array().and_then(|peers| {
                peers.iter().find_map(|p| {
                    if p["address"].as_str() == Some(node2_addr.as_str()) {
                        p["awe_id"].as_str().map(str::to_string)
                    } else {
                        None
                    }
                })
            });
            if status["active_connections"] == 2 {
                if let Some(peer_id) = peer {
                    break peer_id;
                }
            }
            assert!(
                Instant::now() < deadline,
                "node1 did not connect to both peers: {status}\n--- node1 log ---\n{}",
                node_log_tail(&node_logs[0], 600)
            );
            thread::sleep(Duration::from_millis(200));
        };
        assert_eq!(peer_id.len(), 64, "peer awe_id must be 64 hex: {peer_id}");

        let payload: Vec<u8> = (0..2048u32)
            .map(|i| ((i * 17 + i / 5 + 7) % 251) as u8)
            .collect();
        let data_hex = payload
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let stored: serde_json::Value = serde_json::from_str(&post(
            &ui(0),
            "/api/storage/put",
            &format!(r#"{{"filename":"ack-round-trip.bin","data_hex":"{data_hex}"}}"#),
        ))
        .expect("storage put JSON");
        assert_eq!(stored["status"], "stored", "storage put: {stored}");
        let file_id = stored["file_id"]
            .as_str()
            .expect("file_id in storage put response")
            .to_string();

        // Auto-replication: put must report one ACK-confirmed manifest
        // delivery per remote placement node (nodes 2 and 3), and node 2
        // must already durably hold the manifest without any explicit
        // replicate call.
        let replication = stored["manifest_replication"]
            .as_array()
            .expect("manifest_replication array in put response");
        assert_eq!(replication.len(), 2, "auto-replication targets: {stored}");
        assert!(
            replication.iter().all(|r| r["confirmed"] == true),
            "every auto-replication must be ACK-confirmed: {stored}\n--- node2 log ---\n{}",
            node_log_tail(&node_logs[1], 600)
        );
        assert_eq!(stored["manifest_replication_confirmed"], 2);
        let peer_manifest = dirs[1]
            .join("storage")
            .join("manifests")
            .join(format!("{file_id}.json"));
        assert!(
            peer_manifest.is_file(),
            "node2 must hold the auto-replicated manifest"
        );
        let imported = fs::read(&peer_manifest).expect("read imported manifest");

        let replicate_body = format!(r#"{{"recipient":"{peer_id}","file_id":"{file_id}"}}"#);
        let first: serde_json::Value = serde_json::from_str(&post(
            &ui(0),
            "/api/storage/manifests/replicate",
            &replicate_body,
        ))
        .expect("replicate JSON");
        assert_eq!(first["status"], "sent", "first replicate: {first}");
        assert_eq!(
            first["confirmed"],
            true,
            "first replicate must be ACK-confirmed: {first}\n--- node2 log ---\n{}",
            node_log_tail(&node_logs[1], 600)
        );
        assert_eq!(
            first["ack_status"], "already_present",
            "explicit replicate after auto-replication: {first}"
        );

        // Second replication: peer already holds it, ACK says so, and the
        // stored copy is byte-identical (never overwritten).
        let second: serde_json::Value = serde_json::from_str(&post(
            &ui(0),
            "/api/storage/manifests/replicate",
            &replicate_body,
        ))
        .expect("second replicate JSON");
        assert_eq!(second["status"], "sent", "second replicate: {second}");
        assert_eq!(
            second["confirmed"], true,
            "second replicate must be ACK-confirmed: {second}"
        );
        assert_eq!(
            second["ack_status"], "already_present",
            "second replicate ack_status: {second}"
        );
        assert_eq!(
            fs::read(&peer_manifest).expect("re-read imported manifest"),
            imported,
            "already-present replication must not overwrite the manifest"
        );
    }));

    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&root);
    result.expect("manifest ACK round-trip test failed");
}

#[test]
fn identity_peers_registry_persists_across_connections() {
    // Regression: peer_identities state was created fresh per UI
    // connection, so POST /api/identity/announcement reported "recorded"
    // and GET /api/identity/peers on the next connection was always
    // empty. The registry must be shared, and each entry must embed the
    // full signed announcement so consumers (33ID peers adapter) can
    // re-verify the signature instead of trusting a summary.
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "awenet-identity-peers-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).expect("create data dir");
    let listen = reserve_loopback_port();
    let ui_port = reserve_loopback_port();
    let ui = format!("127.0.0.1:{ui_port}");
    let (mut child, _log) = spawn_node(&bin, &root, listen, ui_port);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_health(&ui);
        let announcement = get(&ui, "/api/identity/announcement");
        let parsed: serde_json::Value =
            serde_json::from_str(&announcement).expect("announcement JSON");
        let identity_id = parsed["identityId"]
            .as_str()
            .expect("announcement identityId")
            .to_string();
        let recorded: serde_json::Value =
            serde_json::from_str(&post(&ui, "/api/identity/announcement", &announcement))
                .expect("record JSON");
        assert_eq!(recorded["status"], "recorded", "record: {recorded}");

        // Two separate connections must both see the recorded peer, with
        // the embedded announcement carrying its signature.
        for attempt in 0..2 {
            let peers: serde_json::Value =
                serde_json::from_str(&get(&ui, "/api/identity/peers")).expect("peers JSON");
            let entries = peers["peers"].as_array().expect("peers array");
            assert_eq!(
                entries.len(),
                1,
                "peers attempt {attempt} must list the recorded peer: {peers}"
            );
            assert_eq!(entries[0]["identityId"], identity_id);
            assert_eq!(entries[0]["status"], "local-unapproved");
            assert_eq!(
                entries[0]["announcement"]["identityId"], identity_id,
                "embedded announcement must match: {peers}"
            );
            assert!(
                entries[0]["announcement"]["signature"]
                    .as_str()
                    .is_some_and(|sig| !sig.is_empty()),
                "embedded announcement must carry its signature: {peers}"
            );
        }
        identity_id
    }));

    let _ = child.kill();
    let _ = child.wait();
    let identity_id = match result {
        Ok(identity_id) => identity_id,
        Err(panic) => {
            let _ = fs::remove_dir_all(&root);
            std::panic::resume_unwind(panic);
        }
    };

    // The registry is persisted in the data directory, so a restart
    // on the same data dir reloads (and re-verifies) the recorded
    // peer instead of starting empty.
    assert!(
        root.join("peer-identities.json").is_file(),
        "peer registry file must exist in the data dir"
    );
    let (mut child, _log) = spawn_node(&bin, &root, listen, ui_port);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_health(&ui);
        let peers: serde_json::Value =
            serde_json::from_str(&get(&ui, "/api/identity/peers")).expect("peers JSON");
        let entries = peers["peers"].as_array().expect("peers array");
        assert_eq!(
            entries.len(),
            1,
            "recorded peer must survive a node restart: {peers}"
        );
        assert_eq!(entries[0]["identityId"], identity_id);
        assert_eq!(entries[0]["status"], "local-unapproved");

        // Gossip sync: relaying the recorded announcement back is an
        // idempotent record; a forged sibling is rejected by index
        // and never recorded; a non-closed shape is refused.
        let relayed = entries[0]["announcement"].clone();
        let mut forged = relayed.clone();
        forged["status"] = "approved".into();
        let sync: serde_json::Value = serde_json::from_str(&post(
            &ui,
            "/api/identity/peers/sync",
            &serde_json::json!({"announcements": [relayed, forged]}).to_string(),
        ))
        .expect("sync JSON");
        assert_eq!(sync["status"], "synced", "sync: {sync}");
        assert_eq!(sync["recorded"].as_array().map(Vec::len), Some(1));
        assert_eq!(sync["rejected"][0]["index"], 1, "sync: {sync}");
        let bad_shape: serde_json::Value = serde_json::from_str(&post(
            &ui,
            "/api/identity/peers/sync",
            &serde_json::json!({"announcements": [], "approved": true}).to_string(),
        ))
        .expect("bad shape JSON");
        assert_eq!(bad_shape["status"], "error", "bad shape: {bad_shape}");
        let peers: serde_json::Value =
            serde_json::from_str(&get(&ui, "/api/identity/peers")).expect("peers JSON");
        assert_eq!(
            peers["peers"].as_array().map(Vec::len),
            Some(1),
            "forged gossip must not add a peer: {peers}"
        );

        // Gossip export: exactly the closed {"announcements":[...]}
        // shape sync accepts (own announcement de-duplicated against
        // the recorded copy of itself), every entry
        // local-unapproved, relayable verbatim into sync.
        let export_body = get(&ui, "/api/identity/peers/export");
        let export: serde_json::Value = serde_json::from_str(&export_body).expect("export JSON");
        let export_obj = export.as_object().expect("export object");
        assert_eq!(
            export_obj.keys().collect::<Vec<_>>(),
            vec!["announcements"],
            "export must be the exact closed sync shape: {export}"
        );
        let exported = export["announcements"]
            .as_array()
            .expect("export announcements");
        assert_eq!(exported.len(), 1, "export: {export}");
        assert_eq!(exported[0]["identityId"], identity_id);
        assert_eq!(exported[0]["status"], "local-unapproved");
        assert!(
            exported[0]["signature"]
                .as_str()
                .is_some_and(|sig| !sig.is_empty()),
            "exported announcement must carry its signature: {export}"
        );
        let relayed_sync: serde_json::Value =
            serde_json::from_str(&post(&ui, "/api/identity/peers/sync", &export_body))
                .expect("relayed export sync JSON");
        assert_eq!(relayed_sync["status"], "synced", "sync: {relayed_sync}");
        assert_eq!(
            relayed_sync["recorded"].as_array().map(Vec::len),
            Some(1),
            "export body must be accepted by sync verbatim: {relayed_sync}"
        );
        assert_eq!(
            relayed_sync["rejected"].as_array().map(Vec::len),
            Some(0),
            "sync: {relayed_sync}"
        );
        // Paging past the end is an empty final batch; malformed or
        // unsupported query parameters fail closed with 400.
        let paged: serde_json::Value =
            serde_json::from_str(&get(&ui, "/api/identity/peers/export?offset=1"))
                .expect("paged export JSON");
        assert_eq!(
            paged["announcements"].as_array().map(Vec::len),
            Some(0),
            "offset past the end must be an empty batch: {paged}"
        );
        for bad_path in [
            "/api/identity/peers/export?offset=abc",
            "/api/identity/peers/export?offset=-1",
            "/api/identity/peers/export?offset=0&offset=1",
            "/api/identity/peers/export?approved=true",
        ] {
            let bad = request_raw(
                &ui,
                &format!("GET {bad_path} HTTP/1.1\r\nHost: {ui}\r\nConnection: close\r\n\r\n"),
            );
            assert!(
                bad.starts_with("HTTP/1.1 400 Bad Request"),
                "bad export query {bad_path} must return 400: {bad}"
            );
        }
    }));

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);
    result.expect("identity peers restart persistence test failed");
}

#[test]
fn two_node_gossip_relay_over_stream_206() {
    // Live two-node proof of peer-identity gossip relay (stream
    // 206): two real node processes connect over the peer
    // transport, and each must learn the other's own announcement
    // in GET /api/identity/peers without any HTTP sync call.
    // Node 1 additionally holds a third party's announcement
    // (recorded via the HTTP sync endpoint before connecting);
    // node 2 must learn that third identity too, proving the
    // relay exports recorded peers, not only the sender itself.
    // The delta relay tick is 5s, so convergence is expected well
    // inside the 30s deadline (the old fixed 60s full-resend cycle
    // could not meet it reliably). Entries must stay
    // local-unapproved with their signatures embedded: relay
    // grants no admission or trust. Loopback only; no WAN claim.
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "awenet-gossip-relay-{}-{nonce}",
        std::process::id()
    ));
    let dirs = [root.join("n1"), root.join("n2")];
    for dir in &dirs {
        fs::create_dir_all(dir).expect("create data dir");
    }
    let listen_ports = [reserve_loopback_port(), reserve_loopback_port()];
    let ui_ports = [reserve_loopback_port(), reserve_loopback_port()];
    let ui = |index: usize| format!("127.0.0.1:{}", ui_ports[index]);

    let mut children = Vec::new();
    let mut node_logs = Vec::new();
    for index in 0..2 {
        let (child, log) = spawn_node(&bin, &dirs[index], listen_ports[index], ui_ports[index]);
        children.push(child);
        node_logs.push(log);
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for index in 0..2 {
            wait_for_health(&ui(index));
        }
        let own_id = |index: usize| -> String {
            let announcement: serde_json::Value =
                serde_json::from_str(&get(&ui(index), "/api/identity/announcement"))
                    .expect("announcement JSON");
            announcement["identityId"]
                .as_str()
                .expect("announcement identityId")
                .to_string()
        };
        let node1_id = own_id(0);
        let node2_id = own_id(1);
        assert_ne!(node1_id, node2_id);

        // Neither registry knows anyone before connecting.
        for index in 0..2 {
            let peers: serde_json::Value =
                serde_json::from_str(&get(&ui(index), "/api/identity/peers")).expect("peers JSON");
            assert_eq!(
                peers["peers"].as_array().map(Vec::len),
                Some(0),
                "node{} registry must start empty: {peers}",
                index + 1
            );
        }

        // Gossip metrics baseline: before any peer connection the
        // endpoint must report honest zeroes from the live tracker,
        // not invented activity.
        let gossip_metrics = |index: usize| -> serde_json::Value {
            let raw = request_raw(
                &ui(index),
                &format!(
                    "GET /api/identity/gossip/metrics HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    ui(index)
                ),
            );
            assert!(
                raw.starts_with("HTTP/1.1 200 OK"),
                "gossip metrics node{} must return 200: {raw}",
                index + 1
            );
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).unwrap_or(""))
                .expect("gossip metrics JSON")
        };
        for index in 0..2 {
            let metrics = gossip_metrics(index);
            assert_eq!(metrics["status"], "ok", "metrics: {metrics}");
            assert_eq!(
                metrics["scope"], "this_process_run",
                "metrics must not claim delivery across restarts: {metrics}"
            );
            for field in [
                "peers_tracked",
                "keys_pending",
                "keys_delivered",
                "keys_skipped",
                "peers_in_backoff",
                "sent_keys_total",
                "ack_keys_settled_total",
                "ack_keys_unmatched_total",
                "skipped_keys_total",
                "send_failures_total",
            ] {
                assert_eq!(
                    metrics[field].as_u64(),
                    Some(0),
                    "node{} {field} must start at zero before connecting: {metrics}",
                    index + 1
                );
            }
        }

        // The metrics route is read-only: POST is an honest 405
        // naming the allowed method, not a 404.
        let raw = request_raw(
            &ui(0),
            &format!(
                "POST /api/identity/gossip/metrics HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "POST gossip metrics must return 405: {raw}"
        );
        assert!(
            raw.contains(r#""allow":"GET""#),
            "405 must name the allowed method: {raw}"
        );
        assert!(
            raw.contains("\r\nAllow: GET\r\n"),
            "405 must carry the real Allow header: {raw}"
        );

        // Same honesty for other method-restricted routes:
        // GET on the POST-only connect route and POST on the
        // GET-only passkeys route are 405s naming the method.
        for (request_line, allow) in [
            ("GET /api/connect", r#""allow":"POST""#),
            ("POST /api/security/passkeys", r#""allow":"GET""#),
            // Parameterized routes: user lookup is read-only,
            // a site reads or unpublishes.
            ("POST /api/users/abc", r#""allow":"GET""#),
            ("PUT /api/sites/example.awe", r#""allow":"GET, DELETE""#),
            // Exact siblings win over the parameterized prefix:
            // register/publish stay POST-only, so wrong methods
            // are a 405 naming POST, not the prefix methods. GET
            // register used to fall into the user-lookup arm and
            // answer 400 invalid_awe_id while OPTIONS said POST.
            ("GET /api/users/register", r#""allow":"POST""#),
            ("DELETE /api/users/register", r#""allow":"POST""#),
            ("GET /api/sites/publish", r#""allow":"POST""#),
            ("DELETE /api/sites/publish", r#""allow":"POST""#),
            // Static assets and formerly method-unrestricted
            // read routes are GET-only now, not 200 for POST.
            ("POST /", r#""allow":"GET""#),
            ("POST /api/status", r#""allow":"GET""#),
            ("PUT /api/storage", r#""allow":"GET""#),
            // Economy-prefix routes: wrong method is a 405
            // naming the real methods, not a 404.
            ("DELETE /api/awenetwork/tasks", r#""allow":"GET, POST""#),
            ("GET /api/storefront/orders/3/confirm", r#""allow":"POST""#),
        ] {
            let raw = request_raw(
                &ui(0),
                &format!(
                    "{request_line} HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                    ui(0)
                ),
            );
            assert!(
                raw.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "{request_line} must return 405: {raw}"
            );
            assert!(raw.contains(allow), "405 must name {allow}: {raw}");
            let header = format!(
                "\r\nAllow: {}\r\n",
                allow
                    .trim_start_matches(r#""allow":""#)
                    .trim_end_matches('"')
            );
            assert!(raw.contains(&header), "405 must carry {header:?}: {raw}");
        }
        // Unknown paths stay an honest 404.
        let raw = request_raw(
            &ui(0),
            &format!(
                "GET /api/does-not-exist HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 404 Not Found"),
            "unknown path must stay 404: {raw}"
        );
        assert!(
            !raw.contains("\r\nAllow:"),
            "404 must not carry Allow: {raw}"
        );

        // OPTIONS on known API routes is a 204 naming the real
        // allowed methods, with no body; unknown paths stay 404.
        for (request_line, allow) in [
            ("OPTIONS /api/connect", "POST"),
            ("OPTIONS /api/identity/gossip/metrics", "GET"),
            ("OPTIONS /api/sites/example.awe", "GET, DELETE"),
            ("OPTIONS /api/users/register", "POST"),
            ("OPTIONS /", "GET"),
            ("OPTIONS /api/status", "GET"),
            ("OPTIONS /api/awenetwork/tasks", "GET, POST"),
            ("OPTIONS /api/onecoin/price", "GET"),
        ] {
            let raw = request_raw(
                &ui(0),
                &format!(
                    "{request_line} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    ui(0)
                ),
            );
            assert!(
                raw.starts_with("HTTP/1.1 204 No Content"),
                "{request_line} must return 204: {raw}"
            );
            let header = format!("\r\nAllow: {allow}\r\n");
            assert!(
                raw.contains(&header),
                "{request_line} must carry {header:?}: {raw}"
            );
            assert!(
                raw.ends_with("\r\n\r\n"),
                "{request_line} must not carry a body: {raw:?}"
            );
        }
        let raw = request_raw(
            &ui(0),
            &format!(
                "OPTIONS /api/does-not-exist HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 404 Not Found"),
            "OPTIONS on unknown path must stay 404: {raw}"
        );
        assert!(
            !raw.contains("\r\nAllow:"),
            "404 must not carry Allow: {raw}"
        );
        let raw = request_raw(
            &ui(0),
            &format!(
                "OPTIONS /api/awenetwork/nope HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 404 Not Found"),
            "OPTIONS on unknown economy path must stay 404: {raw}"
        );
        assert!(
            !raw.contains("\r\nAllow:"),
            "404 must not carry Allow: {raw}"
        );

        // Economy path forms agree across methods: the trailing
        // slash the handler accepts runs for GET (not a 405 whose
        // Allow names GET) and is a real 405 for DELETE, while
        // non-canonical forms are a plain 404 for GET and OPTIONS
        // alike, with no Allow claiming a route that never runs.
        let raw = request_raw(
            &ui(0),
            &format!(
                "GET /api/onecoin/price/ HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 200 OK"),
            "GET trailing-slash price route must run the handler: {raw}"
        );
        let raw = request_raw(
            &ui(0),
            &format!(
                "DELETE /api/onecoin/price/ HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 405 Method Not Allowed")
                && raw.contains("\r\nAllow: GET\r\n"),
            "DELETE trailing-slash price route must be 405 Allow GET: {raw}"
        );
        for request_line in [
            "GET //api/onecoin/price",
            "OPTIONS //api/onecoin/price",
            "GET api/onecoin/price",
            "OPTIONS api/onecoin/price",
        ] {
            let raw = request_raw(
                &ui(0),
                &format!(
                    "{request_line} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    ui(0)
                ),
            );
            assert!(
                raw.starts_with("HTTP/1.1 404 Not Found"),
                "{request_line} must stay 404, not 204/405: {raw}"
            );
            assert!(
                !raw.contains("\r\nAllow:"),
                "{request_line} 404 must not carry Allow: {raw}"
            );
        }

        // Economy namespace lookalikes are not claimed by the
        // prefix gate: glued siblings stay plain unknown-path
        // 404s (no Allow, no economy-handler answer) for every
        // method, matching the allowed-methods table.
        for request_line in [
            "GET /api/awenetworkXYZ",
            "OPTIONS /api/awenetworkXYZ",
            "DELETE /api/founderXYZ/tasks",
            "GET /api/storefrontXYZ/orders",
            "GET /api/onecoin/priceXYZ",
        ] {
            let raw = request_raw(
                &ui(0),
                &format!(
                    "{request_line} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    ui(0)
                ),
            );
            assert!(
                raw.starts_with("HTTP/1.1 404 Not Found"),
                "{request_line} must stay 404: {raw}"
            );
            assert!(
                !raw.contains("\r\nAllow:"),
                "{request_line} 404 must not carry Allow: {raw}"
            );
            assert!(
                !raw.contains("unknown economy endpoint"),
                "{request_line} must not reach the economy handler: {raw}"
            );
        }

        // HEAD is GET without a body: a GET route answers 200
        // with GET's Content-Length but no body bytes, and a
        // POST-only route answers the same honest 405 as GET.
        let raw = request_raw(
            &ui(0),
            &format!(
                "HEAD /api/identity/gossip/metrics HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 200 OK"),
            "HEAD on GET route must return 200: {raw}"
        );
        assert!(
            raw.ends_with("\r\n\r\n"),
            "HEAD must not carry a body: {raw:?}"
        );
        assert!(
            !raw.contains("\r\nContent-Length: 0\r\n"),
            "HEAD Content-Length must name the GET body length: {raw}"
        );
        let raw = request_raw(
            &ui(0),
            &format!(
                "HEAD /api/connect HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "HEAD on POST-only route must return 405: {raw}"
        );
        assert!(
            raw.contains("\r\nAllow: POST\r\n"),
            "HEAD 405 must carry the real Allow header: {raw}"
        );
        assert!(
            raw.ends_with("\r\n\r\n"),
            "HEAD 405 must not carry a body: {raw:?}"
        );
        // HEAD routes as GET, so HEAD on the POST-only register
        // sibling is the same bodyless 405, not a user lookup.
        let raw = request_raw(
            &ui(0),
            &format!(
                "HEAD /api/users/register HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 405 Method Not Allowed")
                && raw.contains("\r\nAllow: POST\r\n")
                && raw.ends_with("\r\n\r\n"),
            "HEAD register must be a bodyless 405 Allow POST: {raw:?}"
        );
        // HEAD on the static UI root is also bodyless.
        let raw = request_raw(
            &ui(0),
            &format!(
                "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 200 OK"),
            "HEAD / must return 200: {raw}"
        );
        assert!(
            raw.ends_with("\r\n\r\n"),
            "HEAD / must not carry the HTML body: {raw:?}"
        );

        // Site-host paths are GET-only with the same honesty:
        // wrong methods are 405 + Allow: GET (never a redirect or
        // a served file), OPTIONS is 204 + Allow, HEAD behaves
        // like GET without a body. The id below is unpublished, so
        // HEAD on the site origin earns GET's honest 404 headers.
        let site_id = "a".repeat(64);
        let site_host = format!("{site_id}.localhost:{}", ui_ports[0]);
        for (request_line, host) in [
            (format!("POST /site/{site_id}/index.html"), ui(0)),
            (format!("DELETE /site/{site_id}/index.html"), ui(0)),
            (
                format!("POST /site/{site_id}/index.html"),
                site_host.clone(),
            ),
            ("POST /random-asset.js".to_string(), site_host.clone()),
        ] {
            let raw = request_raw(
                &ui(0),
                &format!(
                    "{request_line} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                ),
            );
            assert!(
                raw.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "{request_line} (Host: {host}) must return 405: {raw}"
            );
            assert!(
                raw.contains("\r\nAllow: GET\r\n"),
                "{request_line} must carry Allow: GET: {raw}"
            );
            assert!(
                raw.contains(r#""allow":"GET""#),
                "{request_line} must name GET in JSON: {raw}"
            );
        }
        for (request_line, host) in [
            (format!("OPTIONS /site/{site_id}/index.html"), ui(0)),
            (
                format!("OPTIONS /site/{site_id}/index.html"),
                site_host.clone(),
            ),
            // Root-relative asset on the site origin: not in the
            // main static table, still answered honestly.
            ("OPTIONS /random-asset.js".to_string(), site_host.clone()),
        ] {
            let raw = request_raw(
                &ui(0),
                &format!("{request_line} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
            );
            assert!(
                raw.starts_with("HTTP/1.1 204 No Content"),
                "{request_line} (Host: {host}) must return 204: {raw}"
            );
            assert!(
                raw.contains("\r\nAllow: GET\r\n"),
                "{request_line} must carry Allow: GET: {raw}"
            );
            assert!(
                raw.ends_with("\r\n\r\n"),
                "{request_line} must not carry a body: {raw:?}"
            );
        }
        // HEAD on the main host redirects like GET, bodyless.
        let raw = request_raw(
            &ui(0),
            &format!(
                "HEAD /site/{site_id}/index.html HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 302 Found")
                && raw.contains(&format!(
                    "Location: http://{site_host}/site/{site_id}/index.html"
                )),
            "HEAD site path must redirect like GET: {raw}"
        );
        assert!(
            raw.ends_with("\r\n\r\n"),
            "HEAD site redirect must not carry a body: {raw:?}"
        );
        // HEAD on the site origin earns GET's status and
        // Content-Length (14 = "Site not found") with no body.
        let raw = request_raw(
            &ui(0),
            &format!(
                "HEAD /site/{site_id}/index.html HTTP/1.1\r\nHost: {site_host}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 404 Not Found"),
            "HEAD unpublished site must return GET's 404: {raw}"
        );
        assert!(
            raw.contains("\r\nContent-Length: 14\r\n"),
            "HEAD must name GET's body length: {raw}"
        );
        assert!(
            raw.ends_with("\r\n\r\n") && !raw.contains("Site not found"),
            "HEAD must not carry the 404 body: {raw:?}"
        );
        // The site origin still cannot reach the control API, and
        // unknown/malformed site paths earn no Allow header.
        let raw = request_raw(
            &ui(0),
            &format!(
                "POST /api/status HTTP/1.1\r\nHost: {site_host}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 403 Forbidden"),
            "site origin API access must stay 403: {raw}"
        );
        let raw = request_raw(
            &ui(0),
            &format!(
                "OPTIONS /site/not-a-site/index.html HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 400 Bad Request"),
            "malformed site id must stay 400: {raw}"
        );
        assert!(
            !raw.contains("\r\nAllow:"),
            "400 must not carry Allow: {raw}"
        );
        let raw = request_raw(
            &ui(0),
            &format!(
                "POST /no-such-path HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                ui(0)
            ),
        );
        assert!(
            raw.starts_with("HTTP/1.1 404 Not Found"),
            "unknown path must stay 404: {raw}"
        );
        assert!(
            !raw.contains("\r\nAllow:"),
            "404 must not carry Allow: {raw}"
        );

        // Record a third party's announcement on node 1 only.
        let third = Identity::from_secret(Username::new("gossip-third-party").unwrap(), [42u8; 32]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs() as i64;
        let third_announcement =
            awep2p_core::peer_identity::build_announcement(&third, &["storage"], now, 3600)
                .expect("third-party announcement");
        let third_id = third_announcement["identityId"]
            .as_str()
            .expect("third-party identityId")
            .to_string();
        let sync: serde_json::Value = serde_json::from_str(&post(
            &ui(0),
            "/api/identity/peers/sync",
            &serde_json::json!({"announcements": [third_announcement]}).to_string(),
        ))
        .expect("sync JSON");
        assert_eq!(sync["status"], "synced", "sync: {sync}");
        assert_eq!(sync["recorded"].as_array().map(Vec::len), Some(1));

        // Connect node 1 -> node 2 over the peer transport; from
        // here on, no HTTP identity call may move announcements
        // between the nodes — only stream-206 gossip can.
        let connect_started = Instant::now();
        let response = post(
            &ui(0),
            &format!("/api/connect?address=127.0.0.1%3A{}", listen_ports[1]),
            "{}",
        );
        assert!(
            response.contains(r#""status":"connecting""#),
            "connect node1 -> node2: {response}"
        );

        let peer_ids = |index: usize| -> Vec<String> {
            let peers: serde_json::Value =
                serde_json::from_str(&get(&ui(index), "/api/identity/peers")).expect("peers JSON");
            peers["peers"]
                .as_array()
                .expect("peers array")
                .iter()
                .map(|entry| {
                    assert_eq!(
                        entry["status"], "local-unapproved",
                        "relayed entry must stay local-unapproved: {entry}"
                    );
                    assert!(
                        entry["announcement"]["signature"]
                            .as_str()
                            .is_some_and(|sig| !sig.is_empty()),
                        "relayed entry must embed its signed announcement: {entry}"
                    );
                    entry["identityId"]
                        .as_str()
                        .expect("peer identityId")
                        .to_string()
                })
                .collect()
        };

        // Node 2 learns node 1 (own announcement) and the third
        // party (recorded-peer relay); node 1 learns node 2.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let node2_knows = peer_ids(1);
            let node1_knows = peer_ids(0);
            if node2_knows.contains(&node1_id)
                && node2_knows.contains(&third_id)
                && node1_knows.contains(&node2_id)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "gossip relay did not converge within 30s: \
                 node1 knows {node1_knows:?}, node2 knows {node2_knows:?}\n\
                 --- node1 log ---\n{}\n--- node2 log ---\n{}",
                node_log_tail(&node_logs[0], 600),
                node_log_tail(&node_logs[1], 600),
            );
            thread::sleep(Duration::from_millis(250));
        }
        assert!(
            connect_started.elapsed() < Duration::from_secs(30),
            "relay convergence must beat the old 60s resend cycle"
        );

        // Delivery is ack-based: each receiver acks the keys it
        // recorded on stream 206 and each sender settles them as
        // delivered, so both node logs must show a settled ack
        // from the other node. Convergence alone would not prove
        // the ack path (a transport-accepted send used to count
        // as handed off with no receiver evidence).
        let ack_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let acked = node_logs.iter().all(|log| {
                node_log_tail(log, 100_000)
                    .lines()
                    .any(|line| line.contains("peer gossip ack from") && line.contains("delivered"))
            });
            if acked {
                break;
            }
            assert!(
                Instant::now() < ack_deadline,
                "both nodes must settle a gossip ack as delivered within 10s\n\
                 --- node1 log ---\n{}\n--- node2 log ---\n{}",
                node_log_tail(&node_logs[0], 600),
                node_log_tail(&node_logs[1], 600),
            );
            thread::sleep(Duration::from_millis(250));
        }

        // The metrics endpoint must reflect that same real ack
        // traffic: each node sent keys, at least one ack settled a
        // pending key as delivered, and settled can never exceed
        // sent. Unmatched is reported as a real counter (its exact
        // value depends on duplicate acks, so only its presence as
        // a number is asserted).
        for index in 0..2 {
            let metrics = gossip_metrics(index);
            assert_eq!(metrics["status"], "ok", "metrics: {metrics}");
            assert_eq!(metrics["scope"], "this_process_run", "metrics: {metrics}");
            let sent = metrics["sent_keys_total"]
                .as_u64()
                .expect("sent_keys_total counter");
            let settled = metrics["ack_keys_settled_total"]
                .as_u64()
                .expect("ack_keys_settled_total counter");
            assert!(
                settled >= 1,
                "node{} must report at least one ack-settled key: {metrics}",
                index + 1
            );
            assert!(
                sent >= settled,
                "node{} settled keys cannot exceed sent keys: {metrics}",
                index + 1
            );
            assert!(
                metrics["keys_delivered"].as_u64().is_some_and(|n| n >= 1),
                "node{} must report delivered keys after ack settlement: {metrics}",
                index + 1
            );
            assert!(
                metrics["peers_tracked"].as_u64().is_some_and(|n| n >= 1),
                "node{} must track its gossip peer: {metrics}",
                index + 1
            );
            assert!(
                metrics["ack_keys_unmatched_total"].as_u64().is_some(),
                "node{} must report the unmatched-ack counter: {metrics}",
                index + 1
            );
        }
    }));

    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&root);
    result.expect("two-node gossip relay test failed");
}

/// Live-node account surface (loopback only): a real spawned node
/// serves the 33ID account endpoints the desktop UI calls --
/// aggregation manifest, enrollment invite, holder consent -- and
/// fails closed on stacked consent and unknown projects. This is
/// the end-to-end evidence behind the UI account panel; unit tests
/// cover the response builders, this covers the running product.
#[test]
fn live_node_account_endpoints_smoke() {
    let bin = PathBuf::from(env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let root = env::temp_dir().join(format!("awep2p-account-smoke-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create data dir");
    let listen = reserve_loopback_port();
    let ui = reserve_loopback_port();
    let (mut child, log) = spawn_node(&bin, &root, listen, ui);
    let addr = format!("127.0.0.1:{ui}");

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_health(&addr);

        // Aggregation: signed manifest, AWENET enrolled, honest
        // linked-local-only, no holder consent yet.
        let raw = request_raw(
            &addr,
            &format!("GET /api/account/aggregation HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        );
        assert!(raw.starts_with("HTTP/1.1 200"), "aggregation: {raw}");
        let manifest: serde_json::Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).unwrap_or(""))
                .expect("manifest json");
        assert_eq!(manifest["status"], "linked-local-only", "{manifest}");
        assert!(manifest.get("holderConsent").is_none(), "{manifest}");
        let projects: Vec<&str> = manifest["enrollments"]
            .as_array()
            .expect("enrollments array")
            .iter()
            .filter_map(|e| e["project"].as_str())
            .collect();
        assert_eq!(projects, vec!["AWENET"], "{manifest}");

        // Invite for a known project; unknown project fails closed.
        let invite_raw = post_raw(
            &addr,
            "/api/account/enrollment/invite",
            r#"{"project":"AWEOS"}"#,
        );
        assert!(
            invite_raw.starts_with("HTTP/1.1 200"),
            "invite: {invite_raw}"
        );
        let bad_raw = post_raw(
            &addr,
            "/api/account/enrollment/invite",
            r#"{"project":"NOPE"}"#,
        );
        assert!(bad_raw.starts_with("HTTP/1.1 400"), "bad invite: {bad_raw}");

        // Holder consent over the live manifest, then stacked
        // consent refused.
        let consent_body = serde_json::json!({ "manifest": manifest }).to_string();
        let consent_raw = post_raw(&addr, "/api/account/holder-consent", &consent_body);
        assert!(
            consent_raw.starts_with("HTTP/1.1 200"),
            "consent: {consent_raw}"
        );
        let approved: serde_json::Value =
            serde_json::from_str(consent_raw.split("\r\n\r\n").nth(1).unwrap_or(""))
                .expect("approved json");
        assert_eq!(
            approved["holderConsent"]["status"], "holder-approved-local-only",
            "{approved}"
        );
        assert_eq!(
            approved["holderConsent"]["approvedProjects"],
            serde_json::json!(["AWENET"]),
            "{approved}"
        );
        let stacked_body = serde_json::json!({ "manifest": approved }).to_string();
        let stacked_raw = post_raw(&addr, "/api/account/holder-consent", &stacked_body);
        assert!(
            stacked_raw.starts_with("HTTP/1.1 400"),
            "stacked consent must fail closed: {stacked_raw}"
        );
    }));

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);
    if result.is_err() {
        eprintln!("node log tail:\n{}", node_log_tail(&log, 2000));
    }
    result.expect("live node account endpoints smoke failed");
}
