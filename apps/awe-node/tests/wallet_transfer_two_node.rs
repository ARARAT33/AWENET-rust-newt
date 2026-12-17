//! Real two-node wallet-to-wallet testnet coin transfer test: two
//! actual `awe-node` processes on loopback, exercising debit on the
//! sender, signed-receipt delivery, credit on import at the
//! receiver, and the refusal cases (insufficient balance,
//! idempotency conflict, import replay, tampered receipt, wrong
//! recipient) through the real HTTP APIs.
//!
//! The sender's accrual is seeded by restarting it with a persisted
//! measured-contribution ledger (the same file the accrue endpoint
//! writes), so the atoms it spends are exactly the measured
//! accrual — nothing is minted by the transfer path. Everything
//! stays testnet accounting: not paid, not spendable.

use awep2p_core::contribution_accounting::{
    AccrualRates, ContributionLedger, ContributionMeasurement, GIB,
};
use awep2p_core::identity::AweId;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct NodeGuard {
    child: Child,
    ui_addr: String,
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
            if stream.read_to_string(&mut body).is_ok() && body.contains(r#""status":"healthy""#)
            {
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
fn two_nodes_transfer_testnet_coin_with_signed_receipts_loopback() {
    let bin = PathBuf::from(std::env::var_os("CARGO_BIN_EXE_awe-node").expect("binary path"));
    let root = std::env::temp_dir().join(format!("awenet-wallet-transfer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let sender_dir = root.join("sender");

    // First boot creates the sender identity; learn its wallet id,
    // then restart with a persisted measured-accrual ledger for
    // exactly that wallet (1 GiB stored + 2 GiB served + 1 h uptime
    // = 11_100 testnet atoms at the default rates).
    let sender_wallet = {
        let sender = spawn_node(&bin, &sender_dir);
        wait_healthy(&sender, "sender");
        let (status, wallet) = get_json(&sender.ui_addr, "/api/wallet");
        assert!(status.contains("200"), "{status} {wallet}");
        assert_eq!(wallet["network"], "testnet");
        assert_eq!(wallet["is_spendable_balance"], false);
        assert_eq!(wallet["available_testnet_atoms"], 0);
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

    let (status, wallet) = get_json(&sender.ui_addr, "/api/wallet");
    assert!(status.contains("200"), "{status} {wallet}");
    assert_eq!(wallet["wallet_id"], sender_wallet);
    assert_eq!(wallet["accrued_testnet_atoms"], 11_100);
    assert_eq!(wallet["available_testnet_atoms"], 11_100);
    assert_eq!(wallet["payout_status"], "testnet_transfer_only_not_paid");
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    let receiver_id = receiver_wallet["wallet_id"]
        .as_str()
        .expect("receiver wallet id")
        .to_string();
    assert_eq!(receiver_wallet["available_testnet_atoms"], 0);

    // Refusals first: overdraw, zero, self-transfer. Nothing is
    // recorded for any of them.
    let (status, refused) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": "11101",
            "idempotency_key": "too-much",
        }),
    );
    assert!(status.contains("409"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "insufficient_testnet_atoms");
    let (status, refused) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": 0,
            "idempotency_key": "zero",
        }),
    );
    assert!(status.contains("400"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "zero_amount");
    let (status, refused) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": sender_wallet,
            "amount_testnet_atoms": 1,
            "idempotency_key": "self",
        }),
    );
    assert!(status.contains("400"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "self_transfer");
    let (_, history) = get_json(&sender.ui_addr, "/api/wallet/transfers");
    assert_eq!(history["transfers_count"], 0);
    assert_eq!(history["available_testnet_atoms"], 11_100);

    // The transfer itself: debit on the sender, signed receipt out.
    let (status, sent) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": "4000",
            "idempotency_key": "pay-1",
            "memo": "thanks for the storage",
        }),
    );
    assert!(status.contains("200"), "{status} {sent}");
    assert_eq!(sent["status"], "transfer_issued");
    assert_eq!(sent["idempotent_replay"], false);
    assert_eq!(sent["available_testnet_atoms"], 7_100);
    assert_eq!(sent["sent_testnet_atoms"], 4_000);
    let receipt = sent["receipt"].clone();
    assert_eq!(receipt["from_wallet"], sender_wallet);
    assert_eq!(receipt["to_wallet"], receiver_id);
    assert_eq!(receipt["amount_testnet_atoms"], 4_000);
    assert_eq!(receipt["network"], "testnet");
    assert_eq!(receipt["payout_status"], "testnet_transfer_only_not_paid");
    assert_eq!(receipt["is_spendable_balance"], false);
    assert_eq!(receipt["direction"], "sent");

    // Idempotent retry: same receipt, no second debit. Same key
    // with different terms: conflict.
    let (status, replay) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": "4000",
            "idempotency_key": "pay-1",
            "memo": "thanks for the storage",
        }),
    );
    assert!(status.contains("200"), "{status} {replay}");
    assert_eq!(replay["idempotent_replay"], true);
    assert_eq!(replay["receipt"]["transfer_id"], receipt["transfer_id"]);
    assert_eq!(replay["available_testnet_atoms"], 7_100);
    let (status, conflict) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": receiver_id,
            "amount_testnet_atoms": "3999",
            "idempotency_key": "pay-1",
            "memo": "thanks for the storage",
        }),
    );
    assert!(status.contains("409"), "{status} {conflict}");
    assert_eq!(conflict["reason_code"], "idempotency_conflict");

    // Receipt verification is honest about what it proves.
    let (status, verified) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/verify",
        &serde_json::json!({ "receipt": receipt }),
    );
    assert!(status.contains("200"), "{status} {verified}");
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["is_spendable_balance"], false);

    // Credit happens only on import at the receiver; replaying the
    // import credits nothing twice.
    let (status, imported) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/import",
        &serde_json::json!({ "receipt": receipt }),
    );
    assert!(status.contains("200"), "{status} {imported}");
    assert_eq!(imported["status"], "transfer_imported");
    assert_eq!(imported["received_testnet_atoms"], 4_000);
    assert_eq!(imported["available_testnet_atoms"], 4_000);
    assert_eq!(imported["receipt"]["direction"], "received");
    let (status, replayed) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/import",
        &serde_json::json!({ "receipt": receipt }),
    );
    assert!(status.contains("409"), "{status} {replayed}");
    assert_eq!(replayed["reason_code"], "transfer_already_imported");
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    assert_eq!(receiver_wallet["available_testnet_atoms"], 4_000);

    // A tampered receipt neither verifies nor imports.
    let mut tampered = receipt.clone();
    tampered["amount_testnet_atoms"] = serde_json::json!(40_000);
    let (_, verified) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/verify",
        &serde_json::json!({ "receipt": tampered }),
    );
    assert_eq!(verified["valid"], false);
    let (status, refused) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfers/import",
        &serde_json::json!({ "receipt": tampered }),
    );
    assert!(status.contains("400"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "transfer_receipt_invalid");

    // A receipt addressed to the receiver cannot credit the sender.
    let (status, refused) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/import",
        &serde_json::json!({ "receipt": receipt }),
    );
    assert!(status.contains("403"), "{status} {refused}");
    assert_eq!(refused["reason_code"], "transfer_wrong_recipient");

    // The receiver can pay onward from what it received; the sender
    // credits on import. Atoms are conserved: 11_100 total.
    let (status, sent_back) = post_json(
        &receiver.ui_addr,
        "/api/wallet/transfer",
        &serde_json::json!({
            "to_wallet": sender_wallet,
            "amount_testnet_atoms": "1500",
            "idempotency_key": "pay-back-1",
        }),
    );
    assert!(status.contains("200"), "{status} {sent_back}");
    assert_eq!(sent_back["available_testnet_atoms"], 2_500);
    let (status, imported_back) = post_json(
        &sender.ui_addr,
        "/api/wallet/transfers/import",
        &serde_json::json!({ "receipt": sent_back["receipt"] }),
    );
    assert!(status.contains("200"), "{status} {imported_back}");
    assert_eq!(imported_back["received_testnet_atoms"], 1_500);
    assert_eq!(imported_back["available_testnet_atoms"], 8_600);
    let (_, receiver_wallet) = get_json(&receiver.ui_addr, "/api/wallet");
    assert_eq!(
        imported_back["available_testnet_atoms"].as_u64().unwrap()
            + receiver_wallet["available_testnet_atoms"].as_u64().unwrap(),
        11_100,
        "testnet atoms are conserved across wallets, never minted"
    );

    // History on both sides with directions.
    let (_, sender_history) = get_json(&sender.ui_addr, "/api/wallet/transfers");
    assert_eq!(sender_history["transfers_count"], 2);
    assert_eq!(sender_history["transfers"][0]["direction"], "sent");
    assert_eq!(sender_history["transfers"][1]["direction"], "received");
    let (_, receiver_history) = get_json(&receiver.ui_addr, "/api/wallet/transfers");
    assert_eq!(receiver_history["transfers_count"], 2);
    assert_eq!(receiver_history["transfers"][0]["direction"], "received");
    assert_eq!(receiver_history["transfers"][1]["direction"], "sent");

    drop(sender);
    drop(receiver);
    let _ = std::fs::remove_dir_all(&root);
}
