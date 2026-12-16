//! Real multi-node integration test: three actual `Node` instances with
//! real identities, real TCP listeners on loopback, and the real
//! authenticated/encrypted transport. This is NOT the discrete-tick
//! simulator and makes no claim about WAN/NAT behavior; it proves the
//! in-process node/transport path end to end: bootstrap, peer discovery
//! records, and payload delivery with authenticated sender identity.

use awep2p_core::identity::{Identity, Username};
use awep2p_core::network::Node;
use std::net::SocketAddr;
use std::time::Duration;

async fn reserve_address() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve loopback port");
    let address = listener.local_addr().expect("reserved address");
    drop(listener);
    address
}

fn node(name: &str, address: SocketAddr) -> Node {
    let identity = Identity::generate(Username::new(name).expect("valid username"));
    Node::new(identity, address)
}

async fn bootstrap_until_connected(node: &Node, seed: SocketAddr) -> usize {
    for _ in 0..50 {
        if let Ok(connected) = node.bootstrap(&[seed]).await {
            if connected > 0 {
                return connected;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("node did not bootstrap from {seed} within 5s");
}

async fn wait_for_payload(node: &Node, stream: u32, expected: &[u8]) -> [u8; 32] {
    for _ in 0..50 {
        for (sender, payload) in node.take_inbox_for_stream(stream) {
            if payload == expected {
                return sender;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("payload not delivered on stream {stream} within 5s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_real_nodes_bootstrap_and_deliver_authenticated_payloads() {
    let addr_a = reserve_address().await;
    let addr_b = reserve_address().await;
    let addr_c = reserve_address().await;
    let a = node("multinode-a", addr_a);
    let b = node("multinode-b", addr_b);
    let c = node("multinode-c", addr_c);
    let id_a = *a.identity.public.awe_id.as_bytes();
    let id_b = *b.identity.public.awe_id.as_bytes();
    let id_c = *c.identity.public.awe_id.as_bytes();

    for n in [&a, &b, &c] {
        let listener = n.clone();
        tokio::spawn(async move {
            let _ = listener.listen().await;
        });
    }

    // Chain topology: A bootstraps from B, C bootstraps from B. A and C
    // never dial each other directly in this test.
    assert!(bootstrap_until_connected(&a, addr_b).await >= 1);
    assert!(bootstrap_until_connected(&c, addr_b).await >= 1);

    // Peer records reflect the real handshakes.
    assert!(a.peers().await.iter().any(|p| p.awe_id == id_b));
    assert!(c.peers().await.iter().any(|p| p.awe_id == id_b));

    // A -> B payload delivery with authenticated sender identity.
    a.send_to_peer(&id_b, 4242, b"hello-from-a".to_vec())
        .await
        .expect("A sends to B");
    assert_eq!(wait_for_payload(&b, 4242, b"hello-from-a").await, id_a);

    // B -> C payload delivery.
    b.send_to_peer(&id_c, 4242, b"hello-from-b".to_vec())
        .await
        .expect("B sends to C");
    assert_eq!(wait_for_payload(&c, 4242, b"hello-from-b").await, id_b);

    // A payload on another stream must not leak into stream 4242's inbox.
    a.send_to_peer(&id_b, 4243, b"other-stream".to_vec())
        .await
        .expect("A sends on other stream");
    assert_eq!(wait_for_payload(&b, 4243, b"other-stream").await, id_a);
    assert!(b
        .take_inbox_for_stream(4242)
        .iter()
        .all(|(_, payload)| payload != b"other-stream"));
}
