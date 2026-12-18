//! NAT traversal slice: STUN (RFC 5389) reflexive-address discovery
//! plus a UDP hole-punch attempt with honest states.
//!
//! Honesty contract:
//! - A reflexive address is only reported after a well-formed STUN
//!   Binding success response whose transaction ID matches the request
//!   we sent. Malformed, mismatched, or error responses are rejected.
//! - NAT kind is `Unknown` until the evidence supports more: one
//!   observation that differs from the local address cannot distinguish
//!   cone from symmetric NAT, so it stays `Unknown`. Two observations
//!   (from two different STUN servers, same local socket) that agree
//!   indicate cone-like mapping; differing mappings indicate symmetric.
//! - A hole punch is only `Succeeded` when a probe acknowledgement
//!   carrying our nonce actually arrives from the peer address. Sending
//!   probes is `Punching`, never success. Loopback success proves only
//!   loopback UDP reachability, not WAN/NAT traversal.

use serde::Serialize;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
pub const STUN_BINDING_ERROR: u16 = 0x0111;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_LEN: usize = 20;

pub const PUNCH_PROBE_PREFIX: &[u8] = b"AWE-PUNCH-v1:";
pub const PUNCH_ACK_PREFIX: &[u8] = b"AWE-PUNCH-ACK-v1:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunError {
    TooShort,
    BadMagicCookie,
    BadLength,
    TransactionMismatch,
    NotBindingSuccess(u16),
    MissingMappedAddress,
    MalformedAttribute,
    UnsupportedFamily(u8),
}

impl std::fmt::Display for StunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "stun message too short"),
            Self::BadMagicCookie => write!(f, "stun magic cookie mismatch"),
            Self::BadLength => write!(f, "stun length field invalid"),
            Self::TransactionMismatch => write!(f, "stun transaction id mismatch"),
            Self::NotBindingSuccess(t) => {
                write!(f, "not a binding success response (type {t:#06x})")
            }
            Self::MissingMappedAddress => write!(f, "no mapped-address attribute"),
            Self::MalformedAttribute => write!(f, "malformed stun attribute"),
            Self::UnsupportedFamily(fam) => write!(f, "unsupported address family {fam}"),
        }
    }
}
impl std::error::Error for StunError {}

pub fn encode_binding_request(transaction_id: &[u8; 12]) -> [u8; HEADER_LEN] {
    let mut msg = [0u8; HEADER_LEN];
    msg[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    msg[2..4].copy_from_slice(&0u16.to_be_bytes());
    msg[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg[8..20].copy_from_slice(transaction_id);
    msg
}

/// Encode a Binding success response carrying XOR-MAPPED-ADDRESS.
/// Used by a local STUN responder (and loopback tests); a production
/// deployment may run this on a publicly reachable node.
pub fn encode_binding_success_response(
    transaction_id: &[u8; 12],
    reflexive: SocketAddr,
) -> Vec<u8> {
    let mut attr_value = Vec::new();
    attr_value.push(0); // reserved
    match reflexive.ip() {
        IpAddr::V4(ip) => {
            attr_value.push(0x01);
            let xport = reflexive.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            attr_value.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from(ip) ^ STUN_MAGIC_COOKIE;
            attr_value.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(ip) => {
            attr_value.push(0x02);
            let xport = reflexive.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            attr_value.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(transaction_id);
            for (i, b) in ip.octets().iter().enumerate() {
                attr_value.push(b ^ mask[i]);
            }
        }
    }
    while attr_value.len() % 4 != 0 {
        attr_value.push(0);
    }
    let mut msg = Vec::with_capacity(HEADER_LEN + 4 + attr_value.len());
    msg.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    msg.extend_from_slice(&((4 + attr_value.len()) as u16).to_be_bytes());
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(transaction_id);
    msg.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    msg.extend_from_slice(&((attr_value.len()) as u16).to_be_bytes());
    msg.extend_from_slice(&attr_value);
    msg
}

/// Validate a Binding request header; returns the transaction ID.
/// Lets a responder reject garbage instead of answering it.
pub fn parse_binding_request(bytes: &[u8]) -> Result<[u8; 12], StunError> {
    let (msg_type, txn) = parse_header(bytes)?;
    if msg_type != STUN_BINDING_REQUEST {
        return Err(StunError::NotBindingSuccess(msg_type));
    }
    Ok(txn)
}

fn parse_header(bytes: &[u8]) -> Result<(u16, [u8; 12]), StunError> {
    if bytes.len() < HEADER_LEN {
        return Err(StunError::TooShort);
    }
    if bytes[0] & 0xC0 != 0 {
        return Err(StunError::BadMagicCookie);
    }
    let msg_type = u16::from_be_bytes([bytes[0], bytes[1]]);
    let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if !length.is_multiple_of(4) || HEADER_LEN + length > bytes.len() {
        return Err(StunError::BadLength);
    }
    let cookie = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(StunError::BadMagicCookie);
    }
    let mut txn = [0u8; 12];
    txn.copy_from_slice(&bytes[8..20]);
    Ok((msg_type, txn))
}

/// Parse a Binding success response and return the reflexive address.
/// XOR-MAPPED-ADDRESS is preferred; plain MAPPED-ADDRESS (RFC 3489
/// servers) is accepted as fallback. Anything malformed is rejected.
pub fn parse_binding_response(
    bytes: &[u8],
    expected_txn: &[u8; 12],
) -> Result<SocketAddr, StunError> {
    let (msg_type, txn) = parse_header(bytes)?;
    if msg_type != STUN_BINDING_SUCCESS {
        return Err(StunError::NotBindingSuccess(msg_type));
    }
    if &txn != expected_txn {
        return Err(StunError::TransactionMismatch);
    }
    let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    let body = &bytes[HEADER_LEN..HEADER_LEN + length];
    let mut offset = 0usize;
    let mut mapped: Option<SocketAddr> = None;
    while offset + 4 <= body.len() {
        let attr_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let attr_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        let value_start = offset + 4;
        if value_start + attr_len > body.len() {
            return Err(StunError::MalformedAttribute);
        }
        let value = &body[value_start..value_start + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS {
            return decode_address(value, true, &txn);
        }
        if attr_type == ATTR_MAPPED_ADDRESS {
            mapped = Some(decode_address(value, false, &txn)?);
        }
        // Attributes are padded to a multiple of 4.
        offset = value_start + attr_len.div_ceil(4) * 4;
    }
    if offset < body.len() && body[offset..].iter().any(|b| *b != 0) {
        return Err(StunError::MalformedAttribute);
    }
    mapped.ok_or(StunError::MissingMappedAddress)
}

fn decode_address(value: &[u8], xor: bool, txn: &[u8; 12]) -> Result<SocketAddr, StunError> {
    if value.len() < 4 {
        return Err(StunError::MalformedAttribute);
    }
    let family = value[1];
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor {
        port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
    }
    match family {
        0x01 => {
            if value.len() < 8 {
                return Err(StunError::MalformedAttribute);
            }
            let mut raw = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
            if xor {
                raw ^= STUN_MAGIC_COOKIE;
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(raw)), port))
        }
        0x02 => {
            if value.len() < 20 {
                return Err(StunError::MalformedAttribute);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if xor {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(txn);
                for i in 0..16 {
                    octets[i] ^= mask[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(StunError::UnsupportedFamily(other)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NatKind {
    /// No evidence yet, or only one differing observation.
    Unknown,
    /// Reflexive address equals the local socket address.
    NoNat,
    /// Same mapping observed via two different servers (cone-like).
    Cone,
    /// Mapping differs per destination (symmetric): hole punching to
    /// an arbitrary peer is unlikely to work with the observed port.
    Symmetric,
}

impl NatKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::NoNat => "no_nat",
            Self::Cone => "cone",
            Self::Symmetric => "symmetric",
        }
    }
}

/// Classify from observations made from the *same* local socket.
/// `second` must come from a different STUN server than `first`.
pub fn classify_nat(local: SocketAddr, first: SocketAddr, second: Option<SocketAddr>) -> NatKind {
    if first == local && second.is_none_or(|s| s == local) {
        return NatKind::NoNat;
    }
    match second {
        None => NatKind::Unknown,
        Some(s) if s == first => NatKind::Cone,
        Some(_) => NatKind::Symmetric,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum PunchState {
    Idle,
    Discovering,
    Discovered,
    Punching { peer: String },
    Succeeded { peer: String },
    Failed { reason: String },
}

impl PunchState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Discovering => "discovering",
            Self::Discovered => "discovered",
            Self::Punching { .. } => "punching",
            Self::Succeeded { .. } => "succeeded",
            Self::Failed { .. } => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NatSnapshot {
    pub state: String,
    pub nat_kind: String,
    pub local_address: Option<String>,
    pub reflexive_address: Option<String>,
    pub second_reflexive_address: Option<String>,
    pub stun_server: Option<String>,
    pub punch_peer: Option<String>,
    pub last_error: Option<String>,
    pub note: String,
}

/// State machine guarding every transition; invalid moves are errors,
/// never silently coerced into a success-looking state.
#[derive(Debug, Clone)]
pub struct NatTraversal {
    state: PunchState,
    nat_kind: NatKind,
    local: Option<SocketAddr>,
    reflexive: Option<SocketAddr>,
    second_reflexive: Option<SocketAddr>,
    stun_server: Option<String>,
    last_error: Option<String>,
}

impl Default for NatTraversal {
    fn default() -> Self {
        Self::new()
    }
}

impl NatTraversal {
    pub fn new() -> Self {
        Self {
            state: PunchState::Idle,
            nat_kind: NatKind::Unknown,
            local: None,
            reflexive: None,
            second_reflexive: None,
            stun_server: None,
            last_error: None,
        }
    }

    pub fn state(&self) -> &PunchState {
        &self.state
    }

    pub fn begin_discovery(&mut self, stun_server: &str) -> Result<(), String> {
        match self.state {
            PunchState::Discovering | PunchState::Punching { .. } => Err(format!(
                "cannot start discovery while {}",
                self.state.as_str()
            )),
            _ => {
                self.state = PunchState::Discovering;
                self.stun_server = Some(stun_server.to_string());
                self.last_error = None;
                Ok(())
            }
        }
    }

    pub fn record_observation(
        &mut self,
        local: SocketAddr,
        first: SocketAddr,
        second: Option<SocketAddr>,
    ) -> Result<(), String> {
        if self.state != PunchState::Discovering {
            return Err(format!(
                "observation recorded while {}, expected discovering",
                self.state.as_str()
            ));
        }
        self.local = Some(local);
        self.reflexive = Some(first);
        self.second_reflexive = second;
        self.nat_kind = classify_nat(local, first, second);
        self.state = PunchState::Discovered;
        Ok(())
    }

    pub fn record_discovery_failure(&mut self, reason: String) -> Result<(), String> {
        if self.state != PunchState::Discovering {
            return Err(format!(
                "discovery failure recorded while {}",
                self.state.as_str()
            ));
        }
        self.last_error = Some(reason.clone());
        self.state = PunchState::Failed { reason };
        Ok(())
    }

    pub fn begin_punch(&mut self, peer: SocketAddr) -> Result<(), String> {
        match self.state {
            PunchState::Discovering | PunchState::Punching { .. } => {
                Err(format!("cannot start punch while {}", self.state.as_str()))
            }
            _ => {
                self.state = PunchState::Punching {
                    peer: peer.to_string(),
                };
                self.last_error = None;
                Ok(())
            }
        }
    }

    pub fn record_punch_result(&mut self, succeeded: bool, reason: &str) -> Result<(), String> {
        let peer = match &self.state {
            PunchState::Punching { peer } => peer.clone(),
            other => {
                return Err(format!(
                    "punch result recorded while {}, expected punching",
                    other.as_str()
                ))
            }
        };
        if succeeded {
            self.state = PunchState::Succeeded { peer };
        } else {
            self.last_error = Some(reason.to_string());
            self.state = PunchState::Failed {
                reason: reason.to_string(),
            };
        }
        Ok(())
    }

    pub fn snapshot(&self) -> NatSnapshot {
        let punch_peer = match &self.state {
            PunchState::Punching { peer } | PunchState::Succeeded { peer } => Some(peer.clone()),
            _ => None,
        };
        NatSnapshot {
            state: self.state.as_str().to_string(),
            nat_kind: self.nat_kind.as_str().to_string(),
            local_address: self.local.map(|a| a.to_string()),
            reflexive_address: self.reflexive.map(|a| a.to_string()),
            second_reflexive_address: self.second_reflexive.map(|a| a.to_string()),
            stun_server: self.stun_server.clone(),
            punch_peer,
            last_error: self.last_error.clone(),
            note: "Reflexive address and NAT kind come only from real STUN responses; \
                   unknown means not checked or inconclusive. A succeeded punch means a \
                   UDP probe acknowledgement arrived from that peer address; on loopback \
                   it proves loopback reachability only, not WAN/NAT traversal."
                .to_string(),
        }
    }
}

fn random_txn() -> [u8; 12] {
    let mut txn = [0u8; 12];
    // std-only entropy: time + pid + address of a stack value. The txn
    // only needs to be unpredictable enough to reject stray responses;
    // it is not a secret.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = now ^ ((std::process::id() as u128) << 64) ^ (&txn as *const _ as u128);
    let mut x = seed | 1;
    for b in txn.iter_mut() {
        // xorshift128-ish step
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x >> 64) as u8;
    }
    txn
}

/// One STUN Binding exchange on an existing socket (so two servers can
/// be queried from the same local mapping for NAT classification).
/// Connecting filters replies to the selected server and makes
/// `local_addr()` report the route-selected interface rather than a
/// wildcard address such as 0.0.0.0.
pub fn stun_query_on(
    socket: &UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> io::Result<SocketAddr> {
    socket.connect(server)?;
    let txn = random_txn();
    socket.set_read_timeout(Some(timeout))?;
    socket.send(&encode_binding_request(&txn))?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        match socket.recv(&mut buf) {
            Ok(n) => {
                return parse_binding_response(&buf[..n], &txn)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
            }
            Err(e)
                if (e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut)
                    && Instant::now() < deadline =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

pub struct DiscoveryOutcome {
    pub local: SocketAddr,
    pub reflexive: SocketAddr,
    pub second_reflexive: Option<SocketAddr>,
    pub nat_kind: NatKind,
}

/// Discover the reflexive address via `server`; if `second_server` is
/// given, query it from the same socket to classify cone vs symmetric.
pub fn discover_reflexive(
    server: SocketAddr,
    second_server: Option<SocketAddr>,
    timeout: Duration,
) -> io::Result<DiscoveryOutcome> {
    let bind: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(bind)?;
    let reflexive = stun_query_on(&socket, server, timeout)?;
    let local = socket.local_addr()?;
    let second_reflexive = match second_server {
        Some(second) => Some(stun_query_on(&socket, second, timeout)?),
        None => None,
    };
    // Reconnecting the same UDP socket to a second server may select a
    // different local interface on multi-homed hosts. Such observations
    // cannot be compared as one NAT mapping, so keep the result unknown.
    let nat_kind = if socket.local_addr()? == local {
        classify_nat(local, reflexive, second_reflexive)
    } else {
        NatKind::Unknown
    };
    Ok(DiscoveryOutcome {
        local,
        reflexive,
        second_reflexive,
        nat_kind,
    })
}

pub fn punch_probe_payload(nonce: &str) -> Vec<u8> {
    let mut v = PUNCH_PROBE_PREFIX.to_vec();
    v.extend_from_slice(nonce.as_bytes());
    v
}

pub fn punch_ack_payload(nonce: &str) -> Vec<u8> {
    let mut v = PUNCH_ACK_PREFIX.to_vec();
    v.extend_from_slice(nonce.as_bytes());
    v
}

/// Attempt a UDP hole punch to `peer` on `socket`: send probes, answer
/// the peer's probes with ACKs, and succeed only when an ACK carrying
/// our nonce arrives from `peer`. Returns Ok(true) on ACK, Ok(false)
/// on timeout, Err on socket failure.
pub fn attempt_hole_punch_on(
    socket: &UdpSocket,
    peer: SocketAddr,
    nonce: &str,
    timeout: Duration,
) -> io::Result<bool> {
    // Reconnect the same socket used for STUN discovery. The local port
    // is preserved, while the OS filters inbound datagrams to this peer.
    socket.connect(peer)?;
    let probe = punch_probe_payload(nonce);
    let expected_ack = punch_ack_payload(nonce);
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        match socket.send(&probe) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) =>
            {
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(e) => return Err(e),
        }
        match socket.recv(&mut buf) {
            Ok(n) => {
                let data = &buf[..n];
                if data == expected_ack.as_slice() {
                    return Ok(true);
                }
                if let Some(rest) = data.strip_prefix(PUNCH_PROBE_PREFIX) {
                    // Answer the connected peer's probe so both sides can
                    // complete; the socket's peer filter rejects other senders.
                    let mut ack = PUNCH_ACK_PREFIX.to_vec();
                    ack.extend_from_slice(rest);
                    let _ = socket.send(&ack);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                ) => {}
            Err(e) => return Err(e),
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
    }
}

pub fn attempt_hole_punch(peer: SocketAddr, nonce: &str, timeout: Duration) -> io::Result<bool> {
    let bind: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(bind)?;
    attempt_hole_punch_on(&socket, peer, nonce, timeout)
}

/// Hard bound on transport hole-punch retries per connection attempt,
/// regardless of configuration, so a connect can never stall unbounded.
pub const MAX_TRANSPORT_PUNCH_ATTEMPTS: u32 = 5;

/// Configuration for the hole-punch attempt the transport makes before
/// falling back to the existing direct TCP connection path.
///
/// Disabled by default: AWENET does not silently contact a third-party
/// STUN server, so the operator (or an explicit caller) must enable it
/// and supply any STUN server. Punch-only mode (enabled, no STUN
/// server) probes the peer address directly without reflexive
/// discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportPunchConfig {
    pub enabled: bool,
    pub stun_server: Option<SocketAddr>,
    pub second_stun_server: Option<SocketAddr>,
    /// Clamped to 1..=MAX_TRANSPORT_PUNCH_ATTEMPTS at attempt time.
    pub max_attempts: u32,
    /// Per-STUN-query timeout, clamped to 50ms..=5s at attempt time.
    pub discovery_timeout: Duration,
    /// Per-punch-attempt timeout, clamped to 50ms..=5s at attempt time.
    pub punch_timeout: Duration,
}

impl Default for TransportPunchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stun_server: None,
            second_stun_server: None,
            max_attempts: 2,
            discovery_timeout: Duration::from_millis(800),
            punch_timeout: Duration::from_millis(600),
        }
    }
}

/// Honest outcome of one transport hole-punch attempt. `status` is one
/// of `not_attempted`, `succeeded`, `failed`, or
/// `blocked_by_environment` (the OS/sandbox denied UDP, e.g. EPERM).
/// `succeeded` is only ever set after a probe ACK carrying our nonce
/// arrived from the peer; every other outcome falls back to the
/// existing direct TCP path, which is named in `fallback`.
#[derive(Debug, Clone, Serialize)]
pub struct TransportPunchReport {
    pub status: String,
    pub peer: Option<String>,
    pub attempts: u32,
    pub reflexive_address: Option<String>,
    pub nat_kind: String,
    pub discovery_error: Option<String>,
    pub last_error: Option<String>,
    pub fallback: String,
    pub note: String,
}

impl Default for TransportPunchReport {
    fn default() -> Self {
        Self::not_attempted(
            None,
            "no transport connection attempted yet in this process",
        )
    }
}

impl TransportPunchReport {
    pub fn not_attempted(peer: Option<SocketAddr>, reason: &str) -> Self {
        Self {
            status: "not_attempted".to_string(),
            peer: peer.map(|p| p.to_string()),
            attempts: 0,
            reflexive_address: None,
            nat_kind: NatKind::Unknown.as_str().to_string(),
            discovery_error: None,
            last_error: Some(reason.to_string()),
            fallback: "direct_tcp".to_string(),
            note: TRANSPORT_PUNCH_NOTE.to_string(),
        }
    }
}

const TRANSPORT_PUNCH_NOTE: &str = "Hole punch is attempted before the direct TCP \
    connection only when enabled by the operator (STUN server configured or \
    punch-only mode). succeeded means a UDP probe acknowledgement arrived from \
    the peer; failed/blocked_by_environment/not_attempted never claim a punched \
    path and the connection falls back to direct TCP.";

fn is_environment_block(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        || matches!(error.raw_os_error(), Some(1) | Some(13)) // EPERM / EACCES
}

fn clamp_timeout(timeout: Duration) -> Duration {
    timeout.clamp(Duration::from_millis(50), Duration::from_secs(5))
}

/// One bounded transport hole-punch attempt to `peer`: reflexive
/// discovery (when a STUN server is configured) and the punch probes
/// share one UDP socket, so the discovered mapping is the mapping the
/// probes leave from. Synchronous; callers run it off the async
/// runtime. Never panics on network failure and never reports success
/// without a nonce ACK from the peer.
pub fn attempt_transport_hole_punch(
    peer: SocketAddr,
    config: &TransportPunchConfig,
) -> TransportPunchReport {
    if !config.enabled {
        return TransportPunchReport::not_attempted(
            Some(peer),
            "transport hole punch not enabled (no STUN server configured and \
             punch-only mode off); AWENET does not silently use a third-party STUN server",
        );
    }
    let mut report = TransportPunchReport {
        status: "failed".to_string(),
        peer: Some(peer.to_string()),
        attempts: 0,
        reflexive_address: None,
        nat_kind: NatKind::Unknown.as_str().to_string(),
        discovery_error: None,
        last_error: None,
        fallback: "direct_tcp".to_string(),
        note: TRANSPORT_PUNCH_NOTE.to_string(),
    };
    let bind: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = match UdpSocket::bind(bind) {
        Ok(socket) => socket,
        Err(e) => {
            report.status = if is_environment_block(&e) {
                "blocked_by_environment".to_string()
            } else {
                "failed".to_string()
            };
            report.last_error = Some(format!("UDP socket bind failed: {e}"));
            return report;
        }
    };
    if let Some(server) = config.stun_server {
        let timeout = clamp_timeout(config.discovery_timeout);
        match stun_query_on(&socket, server, timeout) {
            Ok(reflexive) => {
                report.reflexive_address = Some(reflexive.to_string());
                let local = socket.local_addr().ok();
                let second = match config.second_stun_server {
                    Some(second_server) => match stun_query_on(&socket, second_server, timeout) {
                        Ok(second_reflexive) => Some(second_reflexive),
                        Err(e) => {
                            report.discovery_error =
                                Some(format!("second STUN query to {second_server} failed: {e}"));
                            None
                        }
                    },
                    None => None,
                };
                if let Some(local) = local {
                    let same_local_route = socket.local_addr().ok() == Some(local);
                    let nat_kind = if same_local_route {
                        classify_nat(local, reflexive, second)
                    } else {
                        NatKind::Unknown
                    };
                    report.nat_kind = nat_kind.as_str().to_string();
                }
            }
            Err(e) => {
                // Discovery failure is recorded, not hidden; the punch
                // to the known peer address is still attempted unless
                // the environment blocks UDP outright.
                report.discovery_error = Some(format!("STUN discovery via {server} failed: {e}"));
                if is_environment_block(&e) {
                    report.status = "blocked_by_environment".to_string();
                    report.last_error = Some(format!(
                        "UDP blocked by environment during STUN discovery: {e}"
                    ));
                    return report;
                }
            }
        }
    }
    let max_attempts = config.max_attempts.clamp(1, MAX_TRANSPORT_PUNCH_ATTEMPTS);
    let punch_timeout = clamp_timeout(config.punch_timeout);
    for attempt in 1..=max_attempts {
        report.attempts = attempt;
        let nonce = random_txn()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        match attempt_hole_punch_on(&socket, peer, &nonce, punch_timeout) {
            Ok(true) => {
                report.status = "succeeded".to_string();
                report.last_error = None;
                return report;
            }
            Ok(false) => {
                report.last_error = Some(format!(
                    "no probe acknowledgement from {peer} within {:?} (attempt {attempt}/{max_attempts})",
                    punch_timeout
                ));
            }
            Err(e) => {
                report.last_error = Some(format!("hole punch to {peer} failed: {e}"));
                if is_environment_block(&e) {
                    // Retrying cannot lift an OS/sandbox UDP denial.
                    report.status = "blocked_by_environment".to_string();
                    return report;
                }
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Some sandboxes deny UDP send entirely (EPERM even on loopback).
    /// Loopback tests skip there with a printed reason instead of
    /// faking a pass; they run for real wherever UDP is permitted.
    fn udp_loopback_permitted() -> bool {
        let Ok(a) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(b) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        match b.send_to(b"probe", a.local_addr().unwrap()) {
            Ok(_) => true,
            Err(e) => {
                eprintln!("skipping loopback UDP test: send denied: {e}");
                false
            }
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn binding_request_shape() {
        let txn = [7u8; 12];
        let req = encode_binding_request(&txn);
        assert_eq!(req.len(), 20);
        assert_eq!(parse_binding_request(&req).unwrap(), txn);
    }

    #[test]
    fn response_round_trip_ipv4() {
        let txn = [3u8; 12];
        let reflexive = addr("203.0.113.9:54321");
        let bytes = encode_binding_success_response(&txn, reflexive);
        assert_eq!(parse_binding_response(&bytes, &txn).unwrap(), reflexive);
    }

    #[test]
    fn response_round_trip_ipv6() {
        let txn = [9u8; 12];
        let reflexive = addr("[2001:db8::42]:41000");
        let bytes = encode_binding_success_response(&txn, reflexive);
        assert_eq!(parse_binding_response(&bytes, &txn).unwrap(), reflexive);
    }

    #[test]
    fn malformed_responses_are_rejected() {
        let txn = [1u8; 12];
        let good = encode_binding_success_response(&txn, addr("198.51.100.7:1234"));
        // Too short
        assert_eq!(
            parse_binding_response(&good[..10], &txn),
            Err(StunError::TooShort)
        );
        // Bad magic
        let mut bad = good.clone();
        bad[4] ^= 0xFF;
        assert_eq!(
            parse_binding_response(&bad, &txn),
            Err(StunError::BadMagicCookie)
        );
        // Transaction mismatch
        assert_eq!(
            parse_binding_response(&good, &[2u8; 12]),
            Err(StunError::TransactionMismatch)
        );
        // Error response type
        let mut err = good.clone();
        err[0..2].copy_from_slice(&STUN_BINDING_ERROR.to_be_bytes());
        assert!(matches!(
            parse_binding_response(&err, &txn),
            Err(StunError::NotBindingSuccess(_))
        ));
        // Truncated attribute (length claims more than present)
        let mut trunc = good.clone();
        trunc.truncate(good.len() - 4);
        assert_eq!(
            parse_binding_response(&trunc, &txn),
            Err(StunError::BadLength)
        );
        // No mapped address: header only
        let mut empty = encode_binding_request(&txn).to_vec();
        empty[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        assert_eq!(
            parse_binding_response(&empty, &txn),
            Err(StunError::MissingMappedAddress)
        );
        // Unsupported family
        let mut fam = good.clone();
        fam[20 + 4 + 1] = 0x09;
        assert_eq!(
            parse_binding_response(&fam, &txn),
            Err(StunError::UnsupportedFamily(9))
        );
    }

    #[test]
    fn classification_is_honest() {
        let local = addr("192.168.1.5:41000");
        // One differing observation: cannot tell cone from symmetric.
        assert_eq!(
            classify_nat(local, addr("203.0.113.1:5000"), None),
            NatKind::Unknown
        );
        assert_eq!(
            classify_nat(
                local,
                addr("203.0.113.1:5000"),
                Some(addr("203.0.113.1:5000"))
            ),
            NatKind::Cone
        );
        assert_eq!(
            classify_nat(
                local,
                addr("203.0.113.1:5000"),
                Some(addr("203.0.113.1:6000"))
            ),
            NatKind::Symmetric
        );
        assert_eq!(classify_nat(local, local, None), NatKind::NoNat);
    }

    #[test]
    fn state_machine_transitions() {
        let mut nat = NatTraversal::new();
        assert_eq!(nat.snapshot().state, "idle");
        assert_eq!(nat.snapshot().nat_kind, "unknown");
        // Punch result before punching is an error, not success.
        assert!(nat.record_punch_result(true, "").is_err());
        nat.begin_discovery("stun.example:3478").unwrap();
        assert!(nat.begin_discovery("x:1").is_err());
        assert!(nat.begin_punch(addr("203.0.113.2:9")).is_err());
        nat.record_observation(
            addr("192.168.1.5:41000"),
            addr("203.0.113.1:5000"),
            Some(addr("203.0.113.1:5000")),
        )
        .unwrap();
        let snap = nat.snapshot();
        assert_eq!(snap.state, "discovered");
        assert_eq!(snap.nat_kind, "cone");
        assert_eq!(snap.reflexive_address.as_deref(), Some("203.0.113.1:5000"));
        nat.begin_punch(addr("203.0.113.2:41000")).unwrap();
        assert_eq!(nat.snapshot().state, "punching");
        nat.record_punch_result(false, "no ack within timeout")
            .unwrap();
        let snap = nat.snapshot();
        assert_eq!(snap.state, "failed");
        assert_eq!(snap.last_error.as_deref(), Some("no ack within timeout"));
        // Retry from failed is allowed; success only via punching.
        nat.begin_punch(addr("203.0.113.2:41000")).unwrap();
        nat.record_punch_result(true, "").unwrap();
        assert_eq!(nat.snapshot().state, "succeeded");
    }

    #[test]
    fn discovery_failure_is_recorded_not_hidden() {
        let mut nat = NatTraversal::new();
        nat.begin_discovery("127.0.0.1:9").unwrap();
        nat.record_discovery_failure("timed out".into()).unwrap();
        let snap = nat.snapshot();
        assert_eq!(snap.state, "failed");
        assert!(snap.reflexive_address.is_none());
        assert_eq!(snap.nat_kind, "unknown");
    }

    /// Two loopback STUN endpoints prove that the same UDP socket uses
    /// its route-selected local address and keeps the same mapping across
    /// both queries. This says nothing about WAN/NAT behaviour.
    #[test]
    fn loopback_stun_discovery() {
        if !udp_loopback_permitted() {
            return;
        }
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let second_server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let second_server_addr = second_server.local_addr().unwrap();
        let respond_once = |server: UdpSocket| {
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let (n, from) = server.recv_from(&mut buf).unwrap();
                let txn = parse_binding_request(&buf[..n]).unwrap();
                let resp = encode_binding_success_response(&txn, from);
                server.send_to(&resp, from).unwrap();
            })
        };
        let first_handle = respond_once(server);
        let second_handle = respond_once(second_server);
        let outcome = discover_reflexive(
            server_addr,
            Some(second_server_addr),
            Duration::from_secs(2),
        )
        .unwrap();
        first_handle.join().unwrap();
        second_handle.join().unwrap();
        // On loopback the route-selected local socket and both mapped
        // observations must be exactly the same endpoint.
        assert_eq!(outcome.reflexive.ip(), addr("127.0.0.1:0").ip());
        assert_eq!(outcome.local, outcome.reflexive);
        assert_eq!(outcome.reflexive, outcome.second_reflexive.unwrap());
        assert_eq!(outcome.nat_kind, NatKind::NoNat);
    }

    #[test]
    fn loopback_discovery_times_out_honestly() {
        // Nothing listening: must error, never invent an address.
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let result = discover_reflexive(dead_addr, None, Duration::from_millis(300));
        assert!(result.is_err());
    }

    /// Loopback hole punch: both sides probe and ACK. Proves the
    /// probe/ACK logic on localhost only, not NAT traversal.
    #[test]
    fn loopback_hole_punch() {
        if !udp_loopback_permitted() {
            return;
        }
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            attempt_hole_punch_on(&b, a_addr, "nonce-b", Duration::from_secs(3))
        });
        let a_ok = attempt_hole_punch_on(&a, b_addr, "nonce-a", Duration::from_secs(3)).unwrap();
        let b_ok = handle.join().unwrap().unwrap();
        assert!(a_ok && b_ok);
    }

    #[test]
    fn punch_to_dead_peer_fails_not_succeeds() {
        if !udp_loopback_permitted() {
            return;
        }
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let ok = attempt_hole_punch(dead_addr, "nonce-x", Duration::from_millis(400)).unwrap();
        assert!(!ok);
    }

    #[test]
    fn transport_punch_disabled_is_not_attempted() {
        let report = attempt_transport_hole_punch(
            addr("203.0.113.2:41000"),
            &TransportPunchConfig::default(),
        );
        assert_eq!(report.status, "not_attempted");
        assert_eq!(report.attempts, 0);
        assert_eq!(report.peer.as_deref(), Some("203.0.113.2:41000"));
        assert_eq!(report.fallback, "direct_tcp");
        assert!(report.reflexive_address.is_none());
    }

    /// Enabled punch to a peer that never ACKs: bounded attempts, and
    /// the outcome is failed (UDP allowed) or blocked_by_environment
    /// (sandbox denies UDP send with EPERM) — never succeeded.
    #[test]
    fn transport_punch_to_silent_peer_never_succeeds() {
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let config = TransportPunchConfig {
            enabled: true,
            max_attempts: 99, // must be clamped
            punch_timeout: Duration::from_millis(120),
            ..TransportPunchConfig::default()
        };
        let started = Instant::now();
        let report = attempt_transport_hole_punch(dead_addr, &config);
        assert!(
            report.status == "failed" || report.status == "blocked_by_environment",
            "unexpected status {} ({:?})",
            report.status,
            report.last_error
        );
        assert!(report.attempts >= 1);
        assert!(report.attempts <= MAX_TRANSPORT_PUNCH_ATTEMPTS);
        if report.status == "blocked_by_environment" {
            // EPERM is not retried: one attempt is enough to know.
            assert_eq!(report.attempts, 1);
            eprintln!(
                "transport punch blocked by environment: {:?}",
                report.last_error
            );
        }
        // Bounded: clamped attempts * clamped timeout, plus slack.
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(report.fallback, "direct_tcp");
    }

    /// Loopback responder ACKs probes: discovery + punch on one socket
    /// succeeds only via that ACK. Skips where UDP is denied.
    #[test]
    fn transport_punch_loopback_discovery_and_ack() {
        if !udp_loopback_permitted() {
            return;
        }
        // STUN responder.
        let stun = UdpSocket::bind("127.0.0.1:0").unwrap();
        let stun_addr = stun.local_addr().unwrap();
        let stun_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, from) = stun.recv_from(&mut buf).unwrap();
            let txn = parse_binding_request(&buf[..n]).unwrap();
            let resp = encode_binding_success_response(&txn, from);
            stun.send_to(&resp, from).unwrap();
        });
        // Peer that ACKs any punch probe with its nonce.
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = peer.local_addr().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let peer_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                match peer.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if let Some(rest) = buf[..n].strip_prefix(PUNCH_PROBE_PREFIX) {
                            let mut ack = PUNCH_ACK_PREFIX.to_vec();
                            ack.extend_from_slice(rest);
                            peer.send_to(&ack, from).unwrap();
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        let config = TransportPunchConfig {
            enabled: true,
            stun_server: Some(stun_addr),
            max_attempts: 2,
            discovery_timeout: Duration::from_secs(2),
            punch_timeout: Duration::from_secs(2),
            ..TransportPunchConfig::default()
        };
        let report = attempt_transport_hole_punch(peer_addr, &config);
        stun_handle.join().unwrap();
        peer_handle.join().unwrap();
        assert_eq!(report.status, "succeeded", "{report:?}");
        assert!(report.reflexive_address.is_some());
        assert_eq!(report.nat_kind, "no_nat");
        assert!(report.discovery_error.is_none());
    }

    /// STUN discovery failure is recorded and the punch still runs;
    /// neither failure is dressed up as success.
    #[test]
    fn transport_punch_records_discovery_failure() {
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let config = TransportPunchConfig {
            enabled: true,
            stun_server: Some(dead_addr),
            max_attempts: 1,
            discovery_timeout: Duration::from_millis(150),
            punch_timeout: Duration::from_millis(120),
            ..TransportPunchConfig::default()
        };
        let report = attempt_transport_hole_punch(dead_addr, &config);
        assert_ne!(report.status, "succeeded");
        assert!(report.discovery_error.is_some(), "{report:?}");
        assert!(report.reflexive_address.is_none());
        assert_eq!(report.nat_kind, "unknown");
    }
}
