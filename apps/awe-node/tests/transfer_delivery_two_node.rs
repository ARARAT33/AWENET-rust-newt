//! Real two-node testnet coin transfer network-delivery +
//! verifier-checked sender-honesty test: two actual `awe-node`
//! processes on loopback. The sender accrues measured atoms,
//! settles and gets its receipt co-signed by the second node
//! acting as enrolled verifier; transfers are then delivered
//! over the authenticated peer transport (stream 209) and
//! credited automatically at the recipient (the same second
//! node) with a signed ack, first honestly unverified, then
//! network-verified once the verifier attests sender honesty
//! against the co-signed accrual evidence. Forged, replayed,
//! overdrawn and evidence-free cases are refused.
//!
//! Loopback only: no WAN/NAT claim. Everything stays testnet
//! accounting — not paid, not spendable, never minted.

use awep2p_core::coin_transfer::TransferLedger;
use awep2p_core::contribution_accounting::{
    AccrualRates, ContributionLedger, ContributionMeasurement, GIB,
};
use awep2p_core::identity::{AweId, Identity, Username};
use awep2p_core::transfer_delivery::TransferAttestRequest;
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
fn two_nodes_deliver_transfer_and_verifier_attests_sender_honesty_loopback() {
    let bin = PathBuf::from(std::env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let root = std::env::temp_dir().join(format!(
        "awenet-transfer-delivery-two-node-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let sender_dir = root.join("sender");

    // First boot creates the sender identity; restart it with a
    // persisted measured-accrual ledger (11_100 testnet atoms).
    let sender_wallet = {
        let sender = spawn_node(&bin, &sender_dir);
        wait_healthy(&sender, "sender");
        let (_, wallet) = get_json(&sender.ui_addr, "/api/wallet");
        wallet["wallet_id"]
            .as_str()
            .expect("sender wallet id")
            .to_string()
    };
    let mut accrual = ContributionLedger::new();
    let entry = accrual
        .accrue(
            &AweId::from_hex(&sender_wallet).expect("sender awe id"),
            &ContributionMeasurement {
                period_start_unix: 1_700_000_000,
                period_end_unix: 1_700_000_000 + 3600,
                stored_bytes_confirmed: Some(GIB as u64),
                bytes_served: Some(2 * GIB as u64),
                uptime_seconds: Some(3600),
            },
            &AccrualRates::default(),
            1_700_003_600,
        )
        .expect("seed measured accrual");
    assert_eq!(entry.breakdown.total_atoms, 11_100);
    std::fs::write(
        sender_dir.join("contribution-accounting.json"),
        serde_json::to_vec_pretty(&accrual).expect("serialize accrual ledger"),
    )
    .expect("persist accrual ledger");

    let sender = spawn_node(&bin, &sender_dir);
    let receiver = spawn_node(&bin, &root.join("receiver"));
    wait_healthy(&sender, "sender");
    wait_healthy(&receiver, "receiver");

    // The receiver node is also the enrolled verifier. Learn its
    // key/id and the sender's key via enrollment requests.
    let (status, verifier_enrollment) = post_json(
        &receiver.ui_addr,
        "/api/verifier/enrollment/request",
        &serde_json::json!({}),
    );
    assert!(status.contains("200"), "{status} {verifier_enrollment}");
    let verifier_key = verifier_enrollment["verifier_public_key"]
        .as_str()
        .expect("verifier public key")
        .to_string();
    let verifier_id = verifier_enrollment["verifier"]
        .as_str()
        .expect("verifier id")
        .to_string();
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    let receiver_id = receiver_wallet["wallet_id"]
        .as_str()
        .expect("receiver wallet id")
        .to_string();
    assert_eq!(receiver_id, verifier_id);
    assert_eq!(receiver_wallet["available_testnet_atoms"], 0);
    assert_eq!(
        receiver_wallet["received_network_verified_testnet_atoms"],
        0
    );
    assert_eq!(receiver_wallet["received_unverified_testnet_atoms"], 0);

    // Connect the two real nodes over the peer transport.
    let (status, _) = http(
        &sender.ui_addr,
        "POST",
        &format!("/api/connect?address=127.0.0.1%3A{}", receiver.listen_port),
        "",
    );
    assert!(status.contains("202"), "connect: {status}");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (_, node_status) = get_json(&sender.ui_addr, "/api/status");
        if node_status.to_string().contains(&verifier_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "sender never saw the receiver peer: {node_status}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // Sender settles its measured accrual (self-signed), then the
    // verifier enrollment completes on both trust anchors and the
    // receipt is co-signed over stream 207: now the sender holds
    // network-verified accrual evidence of 11_100 atoms.
    let (status, settled) = post_json(
        &sender.ui_addr,
        "/api/contribution/settle",
        &serde_json::json!({}),
    );
    assert!(status.contains("200"), "{status} {settled}");
    assert_eq!(settled["network_verified"], false);
    let (status, enrolled) = post_json(
        &receiver.ui_addr,
        "/api/founder/verifier/enroll",
        &serde_json::json!({ "public_key": verifier_key }),
    );
    assert!(status.contains("200"), "{status} {enrolled}");
    let (status, submitted) = post_json(
        &sender.ui_addr,
        "/api/verifier/enrollment/request",
        &serde_json::json!({ "request": verifier_enrollment["request"] }),
    );
    assert!(status.contains("200"), "{status} {submitted}");
    let (status, approved) = post_json(
        &sender.ui_addr,
        "/api/founder/verifier/enrollment/approve",
        &serde_json::json!({ "request_id": verifier_enrollment["request_id"] }),
    );
    assert!(status.contains("200"), "{status} {approved}");
    let (status, co_signed) = post_json(
        &sender.ui_addr,
        "/api/contribution/cosign/request",
        &serde_json::json!({ "verifier_public_key_hex": verifier_key }),
    );
    assert!(status.contains("200"), "{status} {co_signed}");
    assert_eq!(co_signed["network_verified"], true);

    // Transfer 1: issued and delivered over the network in one
    // call; the recipient credits automatically and acks signed.
    // No attestation yet, so both sides label it unverified.
    let (status, sent) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": "4000",
            "idempotency_key": "pay-1",
            "memo": "network delivery",
        }),
    );
    assert!(status.contains("200"), "{status} {sent}");
    assert_eq!(sent["status"], "transfer_issued");
    assert_eq!(sent["delivery_status"], "credited_by_recipient");
    assert_eq!(sent["delivery_transport"], "peer_transport_stream_209");
    assert_eq!(sent["network_verified"], false);
    assert_eq!(sent["trust_level"], "unverified_sender_signature_only");
    assert_eq!(sent["delivery_ack"]["status"], "credited");
    assert_eq!(sent["delivery_ack"]["recipient"], receiver_id);
    assert_eq!(sent["delivery_ack"]["network"], "testnet");
    assert_eq!(
        sent["delivery_ack"]["payout_status"],
        "testnet_transfer_only_not_paid"
    );
    assert_eq!(sent["delivery_ack"]["is_spendable_balance"], false);
    assert!(sent["delivery_ack"]["signature"].is_string());
    assert_eq!(sent["available_testnet_atoms"], 7_100);
    let receipt1 = sent["receipt"].clone();
    let transfer1 = receipt1["transfer_id"].as_str().unwrap().to_string();
    assert_eq!(receipt1["network_verified"], false);

    // Recipient credited without any manual import, honestly
    // split as unverified received atoms.
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    assert_eq!(receiver_wallet["received_testnet_atoms"], 4_000);
    assert_eq!(receiver_wallet["received_unverified_testnet_atoms"], 4_000);
    assert_eq!(
        receiver_wallet["received_network_verified_testnet_atoms"],
        0
    );
    assert_eq!(receiver_wallet["available_testnet_atoms"], 4_000);
    let (_, history) = get_json(&receiver.ui_addr, "/api/wallet/transfers");
    assert_eq!(history["transfers"][0]["direction"], "received");
    assert_eq!(
        history["transfers"][0]["trust_level"],
        "unverified_sender_signature_only"
    );
    assert_eq!(history["transfers"][0]["network_verified"], false);

    // Delivery replay credits nothing twice.
    let (status, redelivered) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/deliver",
        &serde_json::json!({ "transfer_id": transfer1 }),
    );
    assert!(status.contains("200"), "{status} {redelivered}");
    assert_eq!(
        redelivered["delivery_status"],
        "already_imported_by_recipient"
    );
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    assert_eq!(receiver_wallet["available_testnet_atoms"], 4_000);

    // Sender-honesty attestation over stream 209: the verifier
    // checks the co-signed evidence (11_100) covers this
    // transfer (4_000) plus prior attested sends (0).
    let (status, attested) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/attest",
        &serde_json::json!({
            "transfer_id": transfer1,
            "verifier_public_key_hex": verifier_key,
        }),
    );
    assert!(status.contains("200"), "{status} {attested}");
    assert_eq!(attested["status"], "attested");
    assert_eq!(attested["network_verified"], true);
    assert_eq!(attested["trust_level"], "verifier_attested");
    assert_eq!(attested["transport"], "peer_transport_stream_209");
    assert_eq!(attested["verified_accrual_testnet_atoms"], 11_100);
    assert_eq!(attested["previously_attested_sent_testnet_atoms"], 0);
    assert_eq!(attested["attested_amount_testnet_atoms"], 4_000);
    assert_eq!(attested["remaining_verified_testnet_atoms"], 7_100);
    assert_eq!(attested["payout_status"], "testnet_transfer_only_not_paid");
    assert_eq!(attested["is_spendable_balance"], false);
    let saved_request = attested["request"].clone();
    let attestation1 = attested["attestation"].clone();

    // Re-delivery now carries the attestation; the recipient
    // stores it and its verdict upgrades to network-verified.
    let (status, redelivered) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/deliver",
        &serde_json::json!({ "transfer_id": transfer1 }),
    );
    assert!(status.contains("200"), "{status} {redelivered}");
    assert_eq!(
        redelivered["delivery_status"],
        "already_imported_by_recipient"
    );
    assert_eq!(redelivered["network_verified"], true);
    assert_eq!(redelivered["trust_level"], "verifier_attested");
    assert_eq!(
        redelivered["delivery_ack"]["attestation_status"],
        "stored_network_verified"
    );
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    assert_eq!(
        receiver_wallet["received_network_verified_testnet_atoms"],
        4_000
    );
    assert_eq!(receiver_wallet["received_unverified_testnet_atoms"], 0);
    assert_eq!(receiver_wallet["available_testnet_atoms"], 4_000);
    let (_, history) = get_json(&receiver.ui_addr, "/api/wallet/transfers");
    assert_eq!(history["transfers"][0]["trust_level"], "verifier_attested");
    assert_eq!(history["transfers"][0]["network_verified"], true);
    assert_eq!(history["received_network_verified_testnet_atoms"], 4_000);

    // Replay of the identical signed attestation request is
    // refused by the verifier; asking again locally is a conflict.
    let (status, replay) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/attest/intake",
        &serde_json::json!({ "request": saved_request }),
    );
    assert!(status.contains("403"), "{status} {replay}");
    assert_eq!(replay["reason_code"], "replayed_request");
    assert_eq!(replay["network_verified"], false);
    assert!(replay["rejection"]["signature"].is_string());
    let (status, again) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/attest",
        &serde_json::json!({
            "transfer_id": transfer1,
            "verifier_public_key_hex": verifier_key,
        }),
    );
    assert!(status.contains("409"), "{status} {again}");
    assert_eq!(again["reason_code"], "already_attested");

    // Transfer 2 spends the rest; cumulative attestation reaches
    // exactly the verified accrual, remaining headroom zero.
    let (status, sent2) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": "7100",
            "idempotency_key": "pay-2",
        }),
    );
    assert!(status.contains("200"), "{status} {sent2}");
    assert_eq!(sent2["delivery_status"], "credited_by_recipient");
    assert_eq!(sent2["available_testnet_atoms"], 0);
    let transfer2 = sent2["receipt"]["transfer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, attested2) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/attest",
        &serde_json::json!({
            "transfer_id": transfer2,
            "verifier_public_key_hex": verifier_key,
        }),
    );
    assert!(status.contains("200"), "{status} {attested2}");
    assert_eq!(attested2["network_verified"], true);
    assert_eq!(attested2["previously_attested_sent_testnet_atoms"], 4_000);
    assert_eq!(attested2["remaining_verified_testnet_atoms"], 0);
    let (status, redelivered2) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/deliver",
        &serde_json::json!({ "transfer_id": transfer2 }),
    );
    assert!(status.contains("200"), "{status} {redelivered2}");
    assert_eq!(redelivered2["network_verified"], true);

    // Overdraw is refused at issuance; atoms are conserved.
    let (status, refused) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": "1",
            "idempotency_key": "too-much",
        }),
    );
    assert!(status.contains("409"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "insufficient_testnet_atoms");
    let (_, sender_wallet_now) = get_json(&sender.ui_addr, "/api/wallet");
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    assert_eq!(sender_wallet_now["available_testnet_atoms"], 0);
    assert_eq!(receiver_wallet["available_testnet_atoms"], 11_100);
    assert_eq!(
        receiver_wallet["received_network_verified_testnet_atoms"],
        11_100
    );
    assert_eq!(receiver_wallet["received_unverified_testnet_atoms"], 0);

    // A dishonest sender with a genuine signature but no verified
    // accrual evidence is refused attestation by the verifier.
    let mallory = Identity::generate(Username::new("mallory").unwrap());
    let mut mallory_ledger = TransferLedger::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let greedy_receipt = mallory_ledger
        .send(
            &mallory,
            &receiver_id,
            1_000_000,
            "greedy",
            "",
            1_000_000,
            now,
        )
        .unwrap()
        .0;
    let verifier_key_bytes: [u8; 32] = hex::decode(&verifier_key).unwrap().try_into().unwrap();
    let greedy_request = TransferAttestRequest::create(
        &mallory,
        greedy_receipt,
        vec![],
        &verifier_key_bytes,
        &[9; 16],
        now,
    )
    .unwrap();
    let (status, refused) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/attest/intake",
        &serde_json::json!({ "request": greedy_request }),
    );
    assert!(status.contains("403"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "no_verified_accrual_evidence");
    assert_eq!(refused["network_verified"], false);

    // A tampered receipt inside an attestation request is refused.
    let mut tampered_request = saved_request.clone();
    tampered_request["receipt"]["amount_testnet_atoms"] = serde_json::json!(40_000);
    let (status, refused) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/attest/intake",
        &serde_json::json!({ "request": tampered_request }),
    );
    assert!(status.contains("403"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "receipt_invalid");

    // Forged attestation never network-verifies; the genuine one
    // does. Receipt signature validity is reported separately.
    let mut forged_attestation = attestation1.clone();
    forged_attestation["verified_accrual_testnet_atoms"] = serde_json::json!(999_999);
    let (status, verified) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/verify",
        &serde_json::json!({ "receipt": receipt1, "attestation": forged_attestation }),
    );
    assert!(status.contains("200"), "{status} {verified}");
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["network_verified"], false);
    assert_eq!(verified["trust_level"], "unverified_sender_signature_only");
    let (status, verified) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/verify",
        &serde_json::json!({ "receipt": receipt1, "attestation": attestation1 }),
    );
    assert!(status.contains("200"), "{status} {verified}");
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["network_verified"], true);
    assert_eq!(verified["trust_level"], "verifier_attested");
    assert_eq!(verified["is_spendable_balance"], false);

    // Tampered receipt import still refused on the manual path.
    let mut tampered_receipt = receipt1.clone();
    tampered_receipt["amount_testnet_atoms"] = serde_json::json!(40_000);
    let (status, refused) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/import",
        &serde_json::json!({ "receipt": tampered_receipt }),
    );
    assert!(status.contains("400"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "transfer_receipt_invalid");
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    assert_eq!(receiver_wallet["available_testnet_atoms"], 11_100);

    drop(sender);
    drop(receiver);
    let _ = std::fs::remove_dir_all(&root);
}
