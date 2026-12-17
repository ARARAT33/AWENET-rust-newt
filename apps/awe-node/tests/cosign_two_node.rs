//! Real two-node remote verifier co-signing test: two actual
//! `awe-node` processes with real identities, connected over the
//! authenticated peer transport on loopback TCP, exercising the
//! full contributor -> remote verifier co-sign -> verify path
//! through the real HTTP APIs and stream 207.
//!
//! Loopback only: this proves the node-to-node protocol and the
//! enrollment/approval gates between two live nodes on one
//! machine. It makes no WAN/NAT claim, and everything stays
//! testnet accounting evidence — not paid, not spendable.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct NodeGuard {
    child: Child,
    ui_addr: String,
    listen_port: u16,
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn reserve_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve loopback port");
    let port = listener.local_addr().expect("reserved address").port();
    drop(listener);
    port
}

fn spawn_node(bin: &PathBuf, data: &PathBuf) -> NodeGuard {
    let listen_port = reserve_loopback_port();
    let ui_port = reserve_loopback_port();
    std::fs::create_dir_all(data).expect("create data dir");
    let child = Command::new(bin)
        .env("AWE_DATA_DIR", data)
        .env("AWE_LISTEN_ADDR", format!("127.0.0.1:{listen_port}"))
        .env("AWE_UI_ADDR", format!("127.0.0.1:{ui_port}"))
        .env("AWE_NO_BROWSER", "1")
        .env("AWE_NO_NATIVE_UI", "1")
        .env_remove("AWE_REQUIRE_ADMITTED_PEERS")
        .env_remove("AWE_NETWORK_FOUNDER_PUBLIC_KEY")
        .env_remove("AWE_NETWORK_ALLOW_CHECKPOINT_BOOTSTRAP")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn awe-node");
    NodeGuard {
        child,
        ui_addr: format!("127.0.0.1:{ui_port}"),
        listen_port,
    }
}

fn http(addr: &str, method: &str, path: &str, body: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to node UI API");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write request");
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                assert!(out.len() < 4 * 1024 * 1024, "response unexpectedly large");
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(error) => panic!("read response: {error}"),
        }
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text.lines().next().unwrap_or("").to_string();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn get_json(addr: &str, path: &str) -> (String, serde_json::Value) {
    let (status, body) = http(addr, "GET", path, "");
    let value = serde_json::from_str(&body)
        .unwrap_or_else(|error| panic!("GET {path} -> {status}: invalid JSON {error}: {body}"));
    (status, value)
}

fn post_json(addr: &str, path: &str, body: &serde_json::Value) -> (String, serde_json::Value) {
    let (status, text) = http(addr, "POST", path, &body.to_string());
    let value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("POST {path} -> {status}: invalid JSON {error}: {text}"));
    (status, value)
}

fn wait_healthy(node: &NodeGuard, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(mut stream) = TcpStream::connect(&node.ui_addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.write_all(
                format!(
                    "GET /api/health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    node.ui_addr
                )
                .as_bytes(),
            );
            let mut body = String::new();
            if stream.read_to_string(&mut body).is_ok() && body.contains(r#""status":"healthy""#) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "{label} node did not become healthy"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn two_nodes_remote_verifier_cosigns_over_peer_transport_loopback() {
    let bin = PathBuf::from(std::env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let root = std::env::temp_dir().join(format!("awenet-cosign-two-node-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let contributor = spawn_node(&bin, &root.join("contributor"));
    let verifier = spawn_node(&bin, &root.join("verifier"));
    wait_healthy(&contributor, "contributor");
    wait_healthy(&verifier, "verifier");

    // Each node signs its own verifier-enrollment request; the
    // response carries its real identity key. Submission is only
    // ever pending — approval is a separate founder act.
    let (status, verifier_enrollment) = post_json(
        &verifier.ui_addr,
        "/api/verifier/enrollment/request",
        &serde_json::json!({}),
    );
    assert!(status.contains("200"), "{status} {verifier_enrollment}");
    assert_eq!(verifier_enrollment["status"], "pending");
    assert_eq!(verifier_enrollment["network_verified"], false);
    let verifier_key = verifier_enrollment["verifier_public_key"]
        .as_str()
        .expect("verifier public key")
        .to_string();
    let verifier_id = verifier_enrollment["verifier"]
        .as_str()
        .expect("verifier id")
        .to_string();
    let (status, contributor_enrollment) = post_json(
        &contributor.ui_addr,
        "/api/verifier/enrollment/request",
        &serde_json::json!({}),
    );
    assert!(status.contains("200"), "{status} {contributor_enrollment}");
    let contributor_key = contributor_enrollment["verifier_public_key"]
        .as_str()
        .expect("contributor public key")
        .to_string();

    // Connect the two real nodes over the peer transport (loopback).
    let (status, _) = http(
        &contributor.ui_addr,
        "POST",
        &format!("/api/connect?address=127.0.0.1%3A{}", verifier.listen_port),
        "",
    );
    assert!(status.contains("202"), "connect: {status}");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (_, node_status) = get_json(&contributor.ui_addr, "/api/status");
        if node_status.to_string().contains(&verifier_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "contributor never saw the verifier peer: {node_status}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // Contributor accrues a measured period and settles it into a
    // self-signed receipt: honestly not network-verified.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (status, accrued) = post_json(
            &contributor.ui_addr,
            "/api/contribution/accrue",
            &serde_json::json!({}),
        );
        if status.contains("200") {
            assert_eq!(accrued["network"], "testnet");
            assert_eq!(accrued["is_spendable_balance"], false);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "accrue never succeeded: {status} {accrued}"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    let (status, settled) = post_json(
        &contributor.ui_addr,
        "/api/contribution/settle",
        &serde_json::json!({}),
    );
    assert!(status.contains("200"), "{status} {settled}");
    assert_eq!(settled["network_verified"], false);
    assert_eq!(settled["verifier_kind"], "self_local_unapproved");
    assert_eq!(settled["receipt"]["trust_level"], "self_signed_local");
    assert_eq!(settled["payout_status"], "accrued_testnet_only_not_paid");

    // Negative: the verifier is only pending (not enrolled), so the
    // remote co-sign ask over the peer transport is refused with a
    // signed rejection naming the pending state.
    let (status, refused) = post_json(
        &contributor.ui_addr,
        "/api/contribution/cosign/request",
        &serde_json::json!({ "verifier_public_key_hex": verifier_key }),
    );
    assert!(status.contains("403"), "{status} {refused}");
    assert_eq!(refused["status"], "rejected");
    assert_eq!(refused["reason_code"], "verifier_pending");
    assert_eq!(refused["network_verified"], false);
    assert_eq!(refused["transport"], "peer_transport_stream_207");
    assert!(refused["rejection"]["signature"].is_string());

    // Negative: self co-signing is refused before anything is sent.
    let (status, self_refused) = post_json(
        &contributor.ui_addr,
        "/api/contribution/cosign/request",
        &serde_json::json!({ "verifier_public_key_hex": contributor_key }),
    );
    assert!(status.contains("400"), "{status} {self_refused}");
    assert_eq!(self_refused["network"], "testnet");

    // Enrollment completes on both trust anchors: the verifier node
    // enrolls itself under its own founder registry, and the
    // contributor-side founder approves the verifier's signed
    // enrollment request into the contributor's registry.
    let (status, enrolled) = post_json(
        &verifier.ui_addr,
        "/api/founder/verifier/enroll",
        &serde_json::json!({ "public_key": verifier_key }),
    );
    assert!(status.contains("200"), "{status} {enrolled}");
    let (status, submitted) = post_json(
        &contributor.ui_addr,
        "/api/verifier/enrollment/request",
        &serde_json::json!({ "request": verifier_enrollment["request"] }),
    );
    assert!(status.contains("200"), "{status} {submitted}");
    assert_eq!(submitted["status"], "pending");
    let (status, approved) = post_json(
        &contributor.ui_addr,
        "/api/founder/verifier/enrollment/approve",
        &serde_json::json!({ "request_id": verifier_enrollment["request_id"] }),
    );
    assert!(status.contains("200"), "{status} {approved}");
    assert_eq!(approved["status"], "approved");

    // The remote co-sign itself: contributor -> verifier peer
    // transport -> co-signature -> contributor registry check.
    let (status, co_signed) = post_json(
        &contributor.ui_addr,
        "/api/contribution/cosign/request",
        &serde_json::json!({ "verifier_public_key_hex": verifier_key }),
    );
    assert!(status.contains("200"), "{status} {co_signed}");
    assert_eq!(co_signed["status"], "co_signed");
    assert_eq!(co_signed["network_verified"], true);
    assert_eq!(co_signed["trust_level"], "remote_co_signed");
    assert_eq!(co_signed["transport"], "peer_transport_stream_207");
    assert_eq!(co_signed["network"], "testnet");
    assert_eq!(co_signed["payout_status"], "accrued_testnet_only_not_paid");
    assert_eq!(co_signed["is_spendable_balance"], false);
    assert_eq!(
        co_signed["cosigned_receipt"]["receipt"]["verifier_kind"], "self_local_unapproved",
        "the original self signature is preserved under the co-signature"
    );
    let saved_request = co_signed["request"].clone();
    assert!(saved_request["request_id"].is_string());

    // Both contributor surfaces now distinguish remote co-signed
    // from self-signed, re-checked at read time.
    let (status, receipts) = get_json(&contributor.ui_addr, "/api/contribution/receipts");
    assert!(status.contains("200"), "{status} {receipts}");
    assert_eq!(receipts["network_verified"], true);
    assert_eq!(receipts["receipts"][0]["trust_level"], "remote_co_signed");
    assert_eq!(
        receipts["receipts"][0]["verification_status"],
        "remote_co_signed_network_verified"
    );
    assert_eq!(receipts["is_spendable_balance"], false);
    let (status, cosign_list) = get_json(&contributor.ui_addr, "/api/contribution/cosign");
    assert!(status.contains("200"), "{status} {cosign_list}");
    assert_eq!(cosign_list["cosigned_count"], 1);
    assert_eq!(cosign_list["network_verified"], true);
    assert_eq!(
        cosign_list["cosigned_receipts"][0]["trust_level"],
        "remote_co_signed"
    );

    // Negative: replaying the identical signed request to the
    // verifier (HTTP twin of the same intake) is refused.
    let (status, replay) = post_json(
        &verifier.ui_addr,
        "/api/contribution/cosign",
        &serde_json::json!({ "request": saved_request }),
    );
    assert!(status.contains("403"), "{status} {replay}");
    assert_eq!(replay["reason_code"], "replayed_request");
    assert_eq!(replay["network_verified"], false);

    // Negative: a tampered receipt inside a request is refused.
    let mut tampered = saved_request.clone();
    let total = tampered["receipt"]["breakdown"]["total_atoms"]
        .as_u64()
        .expect("total atoms");
    tampered["receipt"]["breakdown"]["total_atoms"] = serde_json::json!(total + 1);
    let (status, tampered_refused) = post_json(
        &verifier.ui_addr,
        "/api/contribution/cosign",
        &serde_json::json!({ "request": tampered }),
    );
    assert!(status.contains("403"), "{status} {tampered_refused}");
    assert_eq!(tampered_refused["reason_code"], "receipt_invalid");

    // Retirement on the contributor side revokes network
    // verification at read time; the receipt falls back to honest
    // self-signed local evidence.
    let (status, retired) = post_json(
        &contributor.ui_addr,
        "/api/founder/verifier/retire",
        &serde_json::json!({ "public_key": verifier_key }),
    );
    assert!(status.contains("200"), "{status} {retired}");
    let (_, cosign_list) = get_json(&contributor.ui_addr, "/api/contribution/cosign");
    assert_eq!(cosign_list["network_verified"], false);
    assert_eq!(
        cosign_list["cosigned_receipts"][0]["trust_level"],
        "self_signed_local"
    );
    let (_, receipts) = get_json(&contributor.ui_addr, "/api/contribution/receipts");
    assert_eq!(receipts["network_verified"], false);
    assert_eq!(receipts["receipts"][0]["trust_level"], "self_signed_local");

    drop(contributor);
    drop(verifier);
    let _ = std::fs::remove_dir_all(&root);
}
