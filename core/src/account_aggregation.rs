//! 33ID one-account aggregation contract v1 producer (AWENET adoption).
//!
//! Emits the signed manifest defined by 33ID-
//! (`IDENTITY/ACCOUNT-AGGREGATION-CONTRACT.md`, checked by
//! `tools/account-aggregation-check.mjs`): one account root identity
//! linked to per-project enrollments, each embedding its full signed
//! peer-identity announcement. Signing is two-sided: the account root
//! key signs the exact enrollment list AND each enrollment key signs a
//! link consent naming the account, so nobody can claim someone else's
//! identity. Status is always `"linked-local-only"` — linking proves
//! key possession and consent to link only; it is never approval
//! (`approved: 0`) and never account authentication. Programs without
//! an enrollment are honestly absent (reported missing by consumers),
//! never rendered as enrolled or signed in. 33ID stays a
//! standards/checker center, never a runtime dependency: this module
//! only produces the manifest; consumers re-verify it themselves.
//!
//! The AWENET node holds its peer identity locally, so
//! [`build_awenet_account_manifest`] enrolls AWENET for real and leaves
//! AWEOS / AWE_OS_Cellkernel / 33ID- missing until those programs'
//! keys consent. [`build_account_manifest`] is the general form for
//! any locally held enrollment keys (e.g. the same key enrolled in
//! several projects, the intended interop case). An AWEOS enrollment
//! may embed its device-approval request/grant records verbatim; a
//! grant stays `approved-local-only` and never upgrades the account.

use crate::identity::Identity;
use crate::peer_identity::{
    base64url_decode_canonical, base64url_nopad, build_announcement, identity_id_for, iso8601_utc,
    verify_announcement, MAX_TTL_SEC, PROJECT_SUBJECTS,
};
use rand_core::{OsRng, RngCore};

pub const ACCOUNT_STATUS: &str = "linked-local-only";
/// Canonical note, byte-identical to the 33ID checker's ACCOUNT_NOTE
/// (the note is unsigned, so any other text fails closed there).
pub const ACCOUNT_NOTE: &str = "One-account aggregation manifest. linked-local-only: linking proves key possession and consent to link only; no party has approved this account and this is not authentication of any account.";
/// Canonical enrollment order (also the signed-payload order).
pub const PROJECT_ORDER: [&str; 4] = ["AWENET", "AWEOS", "AWE_OS_Cellkernel", "33ID-"];

/// One project enrollment whose key is held locally: `identity` signs
/// the link consent, and `announcement` must be that identity's full
/// signed peer-identity announcement for `project` (re-verified here,
/// fail-closed). `device_approval` (AWEOS only) is the optional
/// `{"request": ..., "grant": ...}` object embedded verbatim.
pub struct Enrollment<'a> {
    pub project: &'a str,
    pub identity: &'a Identity,
    pub announcement: serde_json::Value,
    pub device_approval: Option<serde_json::Value>,
}

fn subject_for(project: &str) -> Option<&'static str> {
    PROJECT_SUBJECTS
        .iter()
        .find(|(p, _)| *p == project)
        .map(|(_, s)| *s)
}

/// Projects honestly missing from a manifest (not enrolled), in
/// canonical order. Consumers must show these as not enrolled.
pub fn missing_projects(manifest: &serde_json::Value) -> Vec<&'static str> {
    let enrolled: Vec<&str> = manifest
        .get("enrollments")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("project").and_then(|p| p.as_str()))
                .collect()
        })
        .unwrap_or_default();
    PROJECT_ORDER
        .iter()
        .filter(|p| !enrolled.contains(p))
        .copied()
        .collect()
}

// `challenge:scope:expiresAtEpoch` binding of a device-approval
// record, or "-" when absent — exactly as the checker rebuilds it.
fn approval_binding(record: Option<&serde_json::Value>) -> Result<String, String> {
    match record {
        None => Ok("-".to_string()),
        Some(r) => {
            let challenge = r
                .get("challenge")
                .and_then(|v| v.as_str())
                .ok_or("deviceApproval record challenge missing")?;
            let scope = r
                .get("scope")
                .and_then(|v| v.as_str())
                .ok_or("deviceApproval record scope missing")?;
            let expires = r
                .get("expiresAtEpoch")
                .and_then(|v| v.as_i64())
                .ok_or("deviceApproval record expiresAtEpoch missing")?;
            Ok(format!("{challenge}:{scope}:{expires}"))
        }
    }
}

/// Build a signed account-aggregation manifest. Fails closed (Err) on
/// unknown/duplicate/out-of-order enrollments, an announcement that
/// does not verify or does not match its enrollment key, a manifest
/// window outliving any embedded record, deviceApproval on a
/// non-AWEOS enrollment, or a non-positive/over-long TTL. Never emits
/// any status other than `linked-local-only`.
pub fn build_account_manifest(
    account_root: &Identity,
    enrollments: &[Enrollment<'_>],
    issued_at_epoch: i64,
    ttl_sec: i64,
) -> Result<serde_json::Value, String> {
    if ttl_sec <= 0 || ttl_sec > MAX_TTL_SEC {
        return Err(format!("ttl must be 1..={MAX_TTL_SEC} seconds"));
    }
    if !(0..=253_402_300_799).contains(&issued_at_epoch) {
        return Err("issued_at_epoch out of range".into());
    }
    let expires_at_epoch = issued_at_epoch
        .checked_add(ttl_sec)
        .ok_or("expiry overflow")?;
    if enrollments.is_empty() || enrollments.len() > PROJECT_ORDER.len() {
        return Err(format!(
            "enrollments must be 1..={} project enrollments",
            PROJECT_ORDER.len()
        ));
    }

    let account_public_key = account_root.public.public_key;
    let account_id = identity_id_for(&account_public_key);

    // Validate every enrollment before signing anything.
    let mut last_order: Option<usize> = None;
    let mut announcement_nonces: Vec<String> = Vec::new();
    for e in enrollments {
        let subject = subject_for(e.project).ok_or_else(|| {
            format!(
                "unknown project \"{}\" (four-project mission scope)",
                e.project
            )
        })?;
        let order = PROJECT_ORDER.iter().position(|p| *p == e.project).unwrap();
        if last_order.is_some_and(|last| order <= last) {
            return Err(format!(
                "enrollments must be one per project in canonical order ({})",
                PROJECT_ORDER.join(", ")
            ));
        }
        last_order = Some(order);

        // Full re-verification of the embedded announcement at issue
        // time (signature, derivation, TTL, local-unapproved).
        let verified = verify_announcement(&e.announcement, issued_at_epoch)
            .map_err(|err| format!("{} announcement: {err}", e.project))?;
        if verified.project != e.project || verified.subject_kind != subject {
            return Err(format!(
                "{} announcement project/subjectKind mismatch",
                e.project
            ));
        }
        if verified.public_key != e.identity.public.public_key
            || verified.identity_id != identity_id_for(&e.identity.public.public_key)
        {
            return Err(format!(
                "{} announcement does not match the enrollment key (cannot link an identity whose key is not held)",
                e.project
            ));
        }
        if verified.issued_at_epoch > issued_at_epoch {
            return Err(format!(
                "{} announcement issued after the manifest",
                e.project
            ));
        }
        if expires_at_epoch > verified.expires_at_epoch {
            return Err(format!("manifest outlives the {} announcement", e.project));
        }
        if announcement_nonces.contains(&verified.nonce) {
            return Err("announcement nonce reuse across enrollments".into());
        }
        announcement_nonces.push(verified.nonce);

        if let Some(d) = &e.device_approval {
            if e.project != "AWEOS" {
                return Err("deviceApproval is only valid on an AWEOS device enrollment".into());
            }
            let obj = d.as_object().ok_or("deviceApproval must be an object")?;
            for key in obj.keys() {
                if key != "request" && key != "grant" {
                    return Err(format!("deviceApproval unknown field: {key}"));
                }
            }
            let request = obj
                .get("request")
                .ok_or("deviceApproval.request must embed the full signed request object")?;
            // The request must name this enrollment's key and outlive
            // the manifest; full request/grant verification stays with
            // the consumer-side checker (33ID device-approval contract).
            if request.get("identityId").and_then(|v| v.as_str())
                != Some(verified.identity_id.as_str())
                || request.get("publicKey").and_then(|v| v.as_str())
                    != Some(base64url_nopad(&verified.public_key).as_str())
            {
                return Err("deviceApproval request does not match the enrollment key".into());
            }
            for label in ["request", "grant"] {
                if let Some(record) = obj.get(label) {
                    approval_binding(Some(record))?;
                    let record_expires = record["expiresAtEpoch"].as_i64().unwrap();
                    if expires_at_epoch > record_expires {
                        return Err(format!("manifest outlives the device-approval {label}"));
                    }
                }
            }
        }
    }

    // Manifest nonce, single-use across the manifest: never equal to
    // any embedded announcement nonce.
    let nonce = loop {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let candidate = base64url_nopad(&raw);
        if !announcement_nonces.contains(&candidate) {
            break candidate;
        }
    };

    // Enrollment consent signatures (the anti-claiming side), then the
    // account root signature over the exact list (the claiming side).
    // Payloads are byte-identical to the 33ID checker's
    // accountLinkPayload() / accountAggregationPayload().
    let mut enrollment_values = Vec::new();
    let mut payload_lines = vec![
        "33id-account-aggregation-v1".to_string(),
        account_id.clone(),
        ACCOUNT_STATUS.to_string(),
        nonce.clone(),
        issued_at_epoch.to_string(),
        expires_at_epoch.to_string(),
    ];
    for e in enrollments {
        let identity_id = identity_id_for(&e.identity.public.public_key);
        let link_payload = [
            "33id-account-link-v1".to_string(),
            account_id.clone(),
            e.project.to_string(),
            identity_id.clone(),
            nonce.clone(),
            issued_at_epoch.to_string(),
            expires_at_epoch.to_string(),
        ]
        .join("\n");
        let link_signature = base64url_nopad(&e.identity.sign(link_payload.as_bytes()));

        let a = &e.announcement;
        let capabilities: Vec<&str> = a["capabilities"]
            .as_array()
            .map(|caps| caps.iter().filter_map(|c| c.as_str()).collect())
            .unwrap_or_default();
        let (request_binding, grant_binding) = match &e.device_approval {
            Some(d) => (
                approval_binding(d.get("request"))?,
                approval_binding(d.get("grant"))?,
            ),
            None => ("-".to_string(), "-".to_string()),
        };
        payload_lines.push(
            [
                e.project.to_string(),
                subject_for(e.project).unwrap().to_string(),
                identity_id.clone(),
                base64url_nopad(&e.identity.public.public_key),
                a["nonce"].as_str().unwrap_or_default().to_string(),
                capabilities.join(","),
                a["expiresAtEpoch"].as_i64().unwrap_or_default().to_string(),
                request_binding,
                grant_binding,
                link_signature.clone(),
            ]
            .join("|"),
        );

        let mut enrollment = serde_json::json!({
            "project": e.project,
            "subjectKind": subject_for(e.project).unwrap(),
            "identityId": identity_id,
            "publicKey": base64url_nopad(&e.identity.public.public_key),
            "announcement": e.announcement,
            "linkSignature": link_signature,
        });
        if let Some(d) = &e.device_approval {
            enrollment["deviceApproval"] = d.clone();
        }
        enrollment_values.push(enrollment);
    }
    let signature = base64url_nopad(&account_root.sign(payload_lines.join("\n").as_bytes()));

    Ok(serde_json::json!({
        "version": 1,
        "kind": "33id-account-aggregation",
        "algorithm": "Ed25519",
        "accountId": account_id,
        "accountPublicKey": base64url_nopad(&account_public_key),
        "status": ACCOUNT_STATUS,
        "enrollments": enrollment_values,
        "nonce": nonce,
        "issuedAt": iso8601_utc(issued_at_epoch),
        "expiresAt": iso8601_utc(expires_at_epoch),
        "issuedAtEpoch": issued_at_epoch,
        "expiresAtEpoch": expires_at_epoch,
        "signature": signature,
        "note": ACCOUNT_NOTE,
    }))
}

/// The real AWENET producer: enroll this node's peer identity under
/// the account root. AWEOS / AWE_OS_Cellkernel / 33ID- stay honestly
/// missing until their keys consent; nothing here claims approval or
/// authentication (`linked-local-only`, approved: 0).
pub fn build_awenet_account_manifest(
    account_root: &Identity,
    peer_identity: &Identity,
    capabilities: &[&str],
    issued_at_epoch: i64,
    ttl_sec: i64,
) -> Result<serde_json::Value, String> {
    let announcement = build_announcement(peer_identity, capabilities, issued_at_epoch, ttl_sec)?;
    build_account_manifest(
        account_root,
        &[Enrollment {
            project: "AWENET",
            identity: peer_identity,
            announcement,
            device_approval: None,
        }],
        issued_at_epoch,
        ttl_sec,
    )
}

/// Canonical invite note, byte-identical to the 33ID exchange
/// checker's INVITE_NOTE (unsigned, so any other text fails closed).
pub const INVITE_NOTE: &str = "Account enrollment invite. linked-local-only: this invite asks one program identity to consent to link under this account; it is not approval, not authentication, and enrolls nothing by itself.";
/// Canonical bundle note, byte-identical to BUNDLE_NOTE.
pub const BUNDLE_NOTE: &str = "Account enrollment bundle. linked-local-only: the enrollment key consents to link under the named account for the invite window only; no party has approved this account and this is not authentication of any account.";

const INVITE_FIELDS: [&str; 15] = [
    "version",
    "kind",
    "algorithm",
    "accountId",
    "accountPublicKey",
    "project",
    "subjectKind",
    "status",
    "nonce",
    "issuedAt",
    "expiresAt",
    "issuedAtEpoch",
    "expiresAtEpoch",
    "signature",
    "note",
];
const BUNDLE_FIELDS: [&str; 12] = [
    "version",
    "kind",
    "algorithm",
    "accountId",
    "project",
    "subjectKind",
    "status",
    "inviteNonce",
    "issuedAtEpoch",
    "expiresAtEpoch",
    "enrollment",
    "note",
];
const ENROLLMENT_FIELDS: [&str; 7] = [
    "project",
    "subjectKind",
    "identityId",
    "publicKey",
    "announcement",
    "linkSignature",
    "deviceApproval",
];

fn check_closed_fields(
    value: &serde_json::Value,
    fields: &[&str],
    label: &str,
) -> Result<(), String> {
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{label} must be an object"))?;
    for key in obj.keys() {
        if !fields.contains(&key.as_str()) {
            return Err(format!(
                "{label}: unknown field: {key} (exchange v1 is closed; extra claims fail closed)"
            ));
        }
    }
    Ok(())
}

fn random_nonce() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    base64url_nopad(&raw)
}

/// An enrollment invite that passed full verification: the account
/// root really issued it, for this project and window. It enrolls
/// nothing by itself and is never approval or authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedInvite {
    pub account_id: String,
    pub account_public_key: [u8; 32],
    pub project: String,
    pub subject_kind: String,
    pub nonce: String,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
}

fn invite_payload(
    account_id: &str,
    project: &str,
    subject_kind: &str,
    nonce: &str,
    issued_at_epoch: i64,
    expires_at_epoch: i64,
) -> String {
    [
        "33id-enrollment-invite-v1".to_string(),
        account_id.to_string(),
        project.to_string(),
        subject_kind.to_string(),
        nonce.to_string(),
        issued_at_epoch.to_string(),
        expires_at_epoch.to_string(),
    ]
    .join("\n")
}

/// Holder side, step 1: the account root signs an invite asking
/// `project`'s identity to consent to link in the manifest window
/// the invite names. The nonce is fresh and single-use.
pub fn create_enrollment_invite(
    account_root: &Identity,
    project: &str,
    issued_at_epoch: i64,
    ttl_sec: i64,
) -> Result<serde_json::Value, String> {
    let subject_kind = subject_for(project)
        .ok_or_else(|| format!("unknown project \"{project}\" (four-project mission scope)"))?;
    if ttl_sec <= 0 || ttl_sec > MAX_TTL_SEC {
        return Err(format!("ttl must be 1..={MAX_TTL_SEC} seconds"));
    }
    if !(0..=253_402_300_799).contains(&issued_at_epoch) {
        return Err("issued_at_epoch out of range".into());
    }
    let expires_at_epoch = issued_at_epoch
        .checked_add(ttl_sec)
        .ok_or("expiry overflow")?;
    let account_id = identity_id_for(&account_root.public.public_key);
    let nonce = random_nonce();
    let signature = base64url_nopad(
        &account_root.sign(
            invite_payload(
                &account_id,
                project,
                subject_kind,
                &nonce,
                issued_at_epoch,
                expires_at_epoch,
            )
            .as_bytes(),
        ),
    );
    Ok(serde_json::json!({
        "version": 1,
        "kind": "33id-account-enrollment-invite",
        "algorithm": "Ed25519",
        "accountId": account_id,
        "accountPublicKey": base64url_nopad(&account_root.public.public_key),
        "project": project,
        "subjectKind": subject_kind,
        "status": ACCOUNT_STATUS,
        "nonce": nonce,
        "issuedAt": iso8601_utc(issued_at_epoch),
        "expiresAt": iso8601_utc(expires_at_epoch),
        "issuedAtEpoch": issued_at_epoch,
        "expiresAtEpoch": expires_at_epoch,
        "signature": signature,
        "note": INVITE_NOTE,
    }))
}

/// Verify an invite fail-closed, mirroring the 33ID exchange
/// checker: closed fields, linked-local-only only, project/subject
/// pair, canonical base64url, accountId derivation, window at
/// `now_epoch`, canonical note, account-root signature.
pub fn verify_enrollment_invite(
    invite: &serde_json::Value,
    now_epoch: i64,
) -> Result<VerifiedInvite, String> {
    check_closed_fields(invite, &INVITE_FIELDS, "invite")?;
    let get_str = |k: &str| invite.get(k).and_then(|v| v.as_str());
    if invite.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err("invite version must be 1".into());
    }
    if get_str("kind") != Some("33id-account-enrollment-invite") {
        return Err("invite kind must be 33id-account-enrollment-invite".into());
    }
    if get_str("algorithm") != Some("Ed25519") {
        return Err("invite algorithm must be Ed25519".into());
    }
    if get_str("status") != Some(ACCOUNT_STATUS) {
        return Err(
            "invite status must be linked-local-only; an invite can never claim approval or authentication"
                .into(),
        );
    }
    let project = get_str("project").ok_or("invite project missing")?;
    let subject_kind = subject_for(project).ok_or("invite project outside four-project scope")?;
    if get_str("subjectKind") != Some(subject_kind) {
        return Err("invite subjectKind does not match project".into());
    }
    let account_public_key: [u8; 32] = base64url_decode_canonical(
        get_str("accountPublicKey").ok_or("invite accountPublicKey missing")?,
        32,
    )
    .and_then(|v| v.try_into().ok())
    .ok_or("invite accountPublicKey must be canonical base64url (32 bytes)")?;
    let account_id = get_str("accountId").ok_or("invite accountId missing")?;
    if account_id != identity_id_for(&account_public_key) {
        return Err("invite accountId is not the SHA-256 derivation of accountPublicKey".into());
    }
    let nonce = get_str("nonce").ok_or("invite nonce missing")?;
    if base64url_decode_canonical(nonce, 32).is_none() {
        return Err("invite nonce must be canonical base64url (32 bytes)".into());
    }
    let issued_at_epoch = invite
        .get("issuedAtEpoch")
        .and_then(|v| v.as_i64())
        .ok_or("invite issuedAtEpoch must be an integer")?;
    let expires_at_epoch = invite
        .get("expiresAtEpoch")
        .and_then(|v| v.as_i64())
        .ok_or("invite expiresAtEpoch must be an integer")?;
    if !(0..=253_402_300_799).contains(&issued_at_epoch)
        || !(0..=253_402_300_799).contains(&expires_at_epoch)
    {
        return Err("invite epoch out of range".into());
    }
    if expires_at_epoch <= issued_at_epoch || expires_at_epoch - issued_at_epoch > MAX_TTL_SEC {
        return Err("invite expiry must be after issue within max TTL".into());
    }
    if get_str("issuedAt") != Some(iso8601_utc(issued_at_epoch).as_str())
        || get_str("expiresAt") != Some(iso8601_utc(expires_at_epoch).as_str())
    {
        return Err("invite issuedAt/expiresAt do not match epoch fields".into());
    }
    if now_epoch >= expires_at_epoch {
        return Err("invite has expired; the enrollment window is closed".into());
    }
    if now_epoch < issued_at_epoch {
        return Err("invite is not yet valid".into());
    }
    if let Some(note) = invite.get("note") {
        if note.as_str() != Some(INVITE_NOTE) {
            return Err("invite note must be the canonical linked-local-only disclaimer".into());
        }
    }
    let signature: [u8; 64] = base64url_decode_canonical(
        get_str("signature").ok_or("invite signature missing (unsigned claims fail closed)")?,
        64,
    )
    .and_then(|v| v.try_into().ok())
    .ok_or("invite signature must be canonical base64url (64 bytes)")?;
    let payload = invite_payload(
        account_id,
        project,
        subject_kind,
        nonce,
        issued_at_epoch,
        expires_at_epoch,
    );
    if !Identity::verify_strict(&account_public_key, payload.as_bytes(), &signature) {
        return Err(
            "invite signature verification failed (account root did not issue this invite)".into(),
        );
    }
    Ok(VerifiedInvite {
        account_id: account_id.to_string(),
        account_public_key,
        project: project.to_string(),
        subject_kind: subject_kind.to_string(),
        nonce: nonce.to_string(),
        issued_at_epoch,
        expires_at_epoch,
    })
}

// One enrollment consented for an invite window, signed by the
// enrollment key held locally. The announcement must already cover
// the whole invite window and match the key, so nobody can link an
// identity whose key they do not hold.
fn consent_enrollment(
    identity: &Identity,
    announcement: &serde_json::Value,
    invite: &VerifiedInvite,
    project: &str,
    now_epoch: i64,
) -> Result<serde_json::Value, String> {
    let subject_kind =
        subject_for(project).ok_or_else(|| format!("unknown project \"{project}\""))?;
    let verified = verify_announcement(announcement, now_epoch)
        .map_err(|err| format!("{project} announcement: {err}"))?;
    if verified.project != project || verified.subject_kind != subject_kind {
        return Err(format!(
            "{project} announcement project/subjectKind mismatch"
        ));
    }
    if verified.public_key != identity.public.public_key {
        return Err(format!(
            "{project} announcement does not match the enrollment key (cannot link an identity whose key is not held)"
        ));
    }
    if verified.issued_at_epoch > invite.issued_at_epoch {
        return Err(format!(
            "{project} announcement issued after the invite window opens (announce first, then request a fresh invite)"
        ));
    }
    if invite.expires_at_epoch > verified.expires_at_epoch {
        return Err(format!(
            "invite window outlives the {project} announcement (re-announce and request a fresh invite)"
        ));
    }
    if verified.nonce == invite.nonce {
        return Err("announcement nonce reuse (nonces are single-use)".into());
    }
    let identity_id = identity_id_for(&identity.public.public_key);
    let link_payload = [
        "33id-account-link-v1".to_string(),
        invite.account_id.clone(),
        project.to_string(),
        identity_id.clone(),
        invite.nonce.clone(),
        invite.issued_at_epoch.to_string(),
        invite.expires_at_epoch.to_string(),
    ]
    .join("\n");
    Ok(serde_json::json!({
        "project": project,
        "subjectKind": subject_kind,
        "identityId": identity_id,
        "publicKey": base64url_nopad(&identity.public.public_key),
        "announcement": announcement,
        "linkSignature": base64url_nopad(&identity.sign(link_payload.as_bytes())),
    }))
}

/// Holder side for this node: sign an invite for `project` and emit
/// AWENET's own holder enrollment consented for the same
/// nonce/window (announcement issued now, covering the invite).
/// Inviting AWENET itself is refused: the holder enrollment already
/// enrolls this node, a second AWENET enrollment would duplicate.
pub fn create_awenet_invite_with_holder(
    account_root: &Identity,
    peer_identity: &Identity,
    project: &str,
    capabilities: &[&str],
    issued_at_epoch: i64,
    ttl_sec: i64,
) -> Result<(serde_json::Value, serde_json::Value), String> {
    if project == "AWENET" {
        return Err(
            "refusing to invite AWENET from AWENET (holder enrollment already enrolls this node)"
                .into(),
        );
    }
    let invite = create_enrollment_invite(account_root, project, issued_at_epoch, ttl_sec)?;
    let verified = verify_enrollment_invite(&invite, issued_at_epoch)?;
    let announcement_ttl = (ttl_sec + 1800).min(MAX_TTL_SEC);
    let announcement = loop {
        let candidate = build_announcement(
            peer_identity,
            capabilities,
            issued_at_epoch,
            announcement_ttl,
        )?;
        if candidate["nonce"].as_str() != Some(verified.nonce.as_str()) {
            break candidate;
        }
    };
    let holder = consent_enrollment(
        peer_identity,
        &announcement,
        &verified,
        "AWENET",
        issued_at_epoch,
    )?;
    Ok((invite, holder))
}

/// Invited side, step 2: verify the invite (fail closed — forged,
/// expired, approval-claiming, or wrong-project invites get no
/// consent), then sign the link consent with the enrollment key.
/// `announcement` must be this identity's announcement, already
/// covering the invite window.
pub fn create_enrollment_bundle(
    identity: &Identity,
    announcement: &serde_json::Value,
    invite: &serde_json::Value,
    now_epoch: i64,
) -> Result<serde_json::Value, String> {
    let verified = verify_enrollment_invite(invite, now_epoch)
        .map_err(|err| format!("refusing to consent to invalid invite: {err}"))?;
    let enrollment = consent_enrollment(
        identity,
        announcement,
        &verified,
        &verified.project.clone(),
        now_epoch,
    )?;
    Ok(serde_json::json!({
        "version": 1,
        "kind": "33id-account-enrollment-bundle",
        "algorithm": "Ed25519",
        "accountId": verified.account_id,
        "project": verified.project,
        "subjectKind": verified.subject_kind,
        "status": ACCOUNT_STATUS,
        "inviteNonce": verified.nonce,
        "issuedAtEpoch": verified.issued_at_epoch,
        "expiresAtEpoch": verified.expires_at_epoch,
        "enrollment": enrollment,
        "note": BUNDLE_NOTE,
    }))
}

// Verify one enrollment object against an invite window: closed
// fields, announcement fully re-verified and covering the window,
// consent signature by the enrollment key. Enrollments carrying a
// deviceApproval record are refused here: this countersign path
// cannot re-verify device-approval records, so it must not sign
// over them (the 33ID checker remains the verifier for those).
fn verify_enrollment_value(
    enrollment: &serde_json::Value,
    invite: &VerifiedInvite,
    now_epoch: i64,
) -> Result<(), String> {
    check_closed_fields(enrollment, &ENROLLMENT_FIELDS, "enrollment")?;
    if enrollment.get("deviceApproval").is_some() {
        return Err(
            "enrollment carries deviceApproval, which this countersign path cannot re-verify; refusing (fail-closed)"
                .into(),
        );
    }
    let get_str = |k: &str| enrollment.get(k).and_then(|v| v.as_str());
    let project = get_str("project").ok_or("enrollment project missing")?;
    let subject_kind =
        subject_for(project).ok_or("enrollment project outside four-project scope")?;
    if get_str("subjectKind") != Some(subject_kind) {
        return Err("enrollment subjectKind does not match project".into());
    }
    let public_key: [u8; 32] = base64url_decode_canonical(
        get_str("publicKey").ok_or("enrollment publicKey missing")?,
        32,
    )
    .and_then(|v| v.try_into().ok())
    .ok_or("enrollment publicKey must be canonical base64url (32 bytes)")?;
    let identity_id = get_str("identityId").ok_or("enrollment identityId missing")?;
    if identity_id != identity_id_for(&public_key) {
        return Err("enrollment identityId is not the SHA-256 derivation of publicKey".into());
    }
    let announcement = enrollment
        .get("announcement")
        .ok_or("enrollment announcement missing (summary-only enrollments fail closed)")?;
    let verified = verify_announcement(announcement, now_epoch)
        .map_err(|err| format!("enrollment announcement: {err}"))?;
    if verified.project != project
        || verified.subject_kind != subject_kind
        || verified.identity_id != identity_id
        || verified.public_key != public_key
    {
        return Err("enrollment announcement does not match the enrollment".into());
    }
    if verified.issued_at_epoch > invite.issued_at_epoch {
        return Err("enrollment announcement issued after the invite window opens".into());
    }
    if invite.expires_at_epoch > verified.expires_at_epoch {
        return Err("invite window outlives the enrollment announcement".into());
    }
    if verified.nonce == invite.nonce {
        return Err("enrollment announcement nonce reuse".into());
    }
    let link_signature: [u8; 64] = base64url_decode_canonical(
        get_str("linkSignature")
            .ok_or("enrollment linkSignature missing (unsigned claims fail closed)")?,
        64,
    )
    .and_then(|v| v.try_into().ok())
    .ok_or("enrollment linkSignature must be canonical base64url (64 bytes)")?;
    let link_payload = [
        "33id-account-link-v1".to_string(),
        invite.account_id.clone(),
        project.to_string(),
        identity_id.to_string(),
        invite.nonce.clone(),
        invite.issued_at_epoch.to_string(),
        invite.expires_at_epoch.to_string(),
    ]
    .join("\n");
    if !Identity::verify_strict(&public_key, link_payload.as_bytes(), &link_signature) {
        return Err(
            "enrollment linkSignature verification failed (enrollment key did not consent to link under this account)"
                .into(),
        );
    }
    Ok(())
}

/// Verify a bundle against its invite and return the enrollment
/// verbatim. The bundle must answer this exact invite: same
/// account, project, nonce, and window the key consented to.
pub fn verify_enrollment_bundle(
    bundle: &serde_json::Value,
    invite: &serde_json::Value,
    now_epoch: i64,
) -> Result<serde_json::Value, String> {
    let verified_invite =
        verify_enrollment_invite(invite, now_epoch).map_err(|err| format!("invite: {err}"))?;
    check_closed_fields(bundle, &BUNDLE_FIELDS, "bundle")?;
    let get_str = |k: &str| bundle.get(k).and_then(|v| v.as_str());
    if bundle.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err("bundle version must be 1".into());
    }
    if get_str("kind") != Some("33id-account-enrollment-bundle") {
        return Err("bundle kind must be 33id-account-enrollment-bundle".into());
    }
    if get_str("algorithm") != Some("Ed25519") {
        return Err("bundle algorithm must be Ed25519".into());
    }
    if get_str("status") != Some(ACCOUNT_STATUS) {
        return Err(
            "bundle status must be linked-local-only; a bundle can never claim approval or authentication"
                .into(),
        );
    }
    if get_str("accountId") != Some(verified_invite.account_id.as_str())
        || get_str("project") != Some(verified_invite.project.as_str())
        || get_str("subjectKind") != Some(verified_invite.subject_kind.as_str())
        || get_str("inviteNonce") != Some(verified_invite.nonce.as_str())
        || bundle.get("issuedAtEpoch").and_then(|v| v.as_i64())
            != Some(verified_invite.issued_at_epoch)
        || bundle.get("expiresAtEpoch").and_then(|v| v.as_i64())
            != Some(verified_invite.expires_at_epoch)
    {
        return Err(
            "bundle does not match the invite (consent was for a different account/project/window)"
                .into(),
        );
    }
    if let Some(note) = bundle.get("note") {
        if note.as_str() != Some(BUNDLE_NOTE) {
            return Err("bundle note must be the canonical linked-local-only disclaimer".into());
        }
    }
    let enrollment = bundle
        .get("enrollment")
        .ok_or("bundle enrollment missing (summary-only bundles fail closed)")?
        .clone();
    if enrollment.get("project").and_then(|v| v.as_str()) != Some(verified_invite.project.as_str())
    {
        return Err("bundle enrollment project does not match the invited project".into());
    }
    verify_enrollment_value(&enrollment, &verified_invite, now_epoch)?;
    Ok(enrollment)
}

/// Holder side, step 3: countersign. The invite must name this
/// account root; bundle and holder enrollments are fully
/// re-verified for the invite window before the root signs the
/// canonical enrollment list. Programs that never consented stay
/// honestly missing; status is linked-local-only, approved 0.
pub fn assemble_account_manifest(
    account_root: &Identity,
    invite: &serde_json::Value,
    bundle: &serde_json::Value,
    holder_enrollments: &[serde_json::Value],
    now_epoch: i64,
) -> Result<serde_json::Value, String> {
    let verified_invite = verify_enrollment_invite(invite, now_epoch)?;
    if verified_invite.account_public_key != account_root.public.public_key
        || verified_invite.account_id != identity_id_for(&account_root.public.public_key)
    {
        return Err(
            "invite was not issued by this account root; refusing to countersign another account's enrollment"
                .into(),
        );
    }
    let mut enrollments = vec![verify_enrollment_bundle(bundle, invite, now_epoch)?];
    for holder in holder_enrollments {
        verify_enrollment_value(holder, &verified_invite, now_epoch)?;
        enrollments.push(holder.clone());
    }
    let projects: Vec<&str> = enrollments
        .iter()
        .filter_map(|e| e.get("project").and_then(|p| p.as_str()))
        .collect();
    if projects.len() != enrollments.len()
        || projects
            .iter()
            .any(|p| projects.iter().filter(|q| q == &p).count() > 1)
    {
        return Err(format!(
            "duplicate enrollment project in assembly ({}); one enrollment per project",
            projects.join(", ")
        ));
    }
    enrollments.sort_by_key(|e| {
        PROJECT_ORDER
            .iter()
            .position(|p| Some(*p) == e.get("project").and_then(|v| v.as_str()))
            .unwrap_or(usize::MAX)
    });
    let mut payload_lines = vec![
        "33id-account-aggregation-v1".to_string(),
        verified_invite.account_id.clone(),
        ACCOUNT_STATUS.to_string(),
        verified_invite.nonce.clone(),
        verified_invite.issued_at_epoch.to_string(),
        verified_invite.expires_at_epoch.to_string(),
    ];
    for e in &enrollments {
        let a = &e["announcement"];
        let capabilities: Vec<&str> = a["capabilities"]
            .as_array()
            .map(|caps| caps.iter().filter_map(|c| c.as_str()).collect())
            .unwrap_or_default();
        payload_lines.push(
            [
                e["project"].as_str().unwrap_or_default().to_string(),
                e["subjectKind"].as_str().unwrap_or_default().to_string(),
                e["identityId"].as_str().unwrap_or_default().to_string(),
                e["publicKey"].as_str().unwrap_or_default().to_string(),
                a["nonce"].as_str().unwrap_or_default().to_string(),
                capabilities.join(","),
                a["expiresAtEpoch"].as_i64().unwrap_or_default().to_string(),
                "-".to_string(),
                "-".to_string(),
                e["linkSignature"].as_str().unwrap_or_default().to_string(),
            ]
            .join("|"),
        );
    }
    let signature = base64url_nopad(&account_root.sign(payload_lines.join("\n").as_bytes()));
    Ok(serde_json::json!({
        "version": 1,
        "kind": "33id-account-aggregation",
        "algorithm": "Ed25519",
        "accountId": verified_invite.account_id,
        "accountPublicKey": base64url_nopad(&account_root.public.public_key),
        "status": ACCOUNT_STATUS,
        "enrollments": enrollments,
        "nonce": verified_invite.nonce,
        "issuedAt": iso8601_utc(verified_invite.issued_at_epoch),
        "expiresAt": iso8601_utc(verified_invite.expires_at_epoch),
        "issuedAtEpoch": verified_invite.issued_at_epoch,
        "expiresAtEpoch": verified_invite.expires_at_epoch,
        "signature": signature,
        "note": ACCOUNT_NOTE,
    }))
}

/// Canonical holder-consent constants, byte-identical to the 33ID
/// checker's (contract "Holder consent / approval v1").
pub const HOLDER_CONSENT_KIND: &str = "33id-account-holder-consent";
pub const HOLDER_CONSENT_SCOPE: &str = "approve-enrollments-local-only";
pub const HOLDER_CONSENT_STATUS: &str = "holder-approved-local-only";
pub const HOLDER_CONSENT_NOTE: &str = "Account holder consent. holder-approved-local-only: the account root key approved exactly the enrollments of the bound manifest for local use; this is not third-party or governance approval and is not authentication of any account.";
pub const ACCOUNT_NOTE_HOLDER_APPROVED: &str = "One-account aggregation manifest with account holder consent. linked-local-only, holder-approved-local-only: the account root key approved exactly these enrollments for local use; no third party has approved this account and this is not authentication of any account.";

const MANIFEST_FIELDS: [&str; 15] = [
    "version",
    "kind",
    "algorithm",
    "accountId",
    "accountPublicKey",
    "status",
    "enrollments",
    "nonce",
    "issuedAt",
    "expiresAt",
    "issuedAtEpoch",
    "expiresAtEpoch",
    "signature",
    "note",
    "holderConsent",
];

/// Holder side, approval step: the account root approves exactly the
/// enrollments of exactly one manifest it issued, by embedding a
/// signed `holderConsent` bound to that manifest by SHA-256 digest
/// (contract "Holder consent / approval v1"). The manifest is fully
/// re-verified first — closed fields, this root's account, live
/// window, canonical enrollment order, every announcement and link
/// consent, and the root signature over the enrollment list — so a
/// tampered, expired, foreign, or already-approved manifest gets no
/// consent (fail-closed; approval never stacks and never outlives
/// the manifest). Enrollments carrying `deviceApproval` are refused
/// here because this path cannot re-verify those records, exactly
/// like the assemble countersign. The result is
/// holder-approved-local-only: the holder approving their own
/// enrollments for local use, never third-party/governance approval
/// and never authentication.
pub fn approve_account_manifest(
    account_root: &Identity,
    manifest: &serde_json::Value,
    now_epoch: i64,
    ttl_sec: Option<i64>,
) -> Result<serde_json::Value, String> {
    use sha2::{Digest, Sha256};
    check_closed_fields(manifest, &MANIFEST_FIELDS, "manifest")?;
    if manifest.get("holderConsent").is_some() {
        return Err(
            "manifest already carries a holderConsent; refusing to stack or silently replace an approval (fail-closed)"
                .into(),
        );
    }
    let get_str = |k: &str| manifest.get(k).and_then(|v| v.as_str());
    if manifest.get("version").and_then(|v| v.as_i64()) != Some(1)
        || get_str("kind") != Some("33id-account-aggregation")
        || get_str("algorithm") != Some("Ed25519")
        || get_str("status") != Some(ACCOUNT_STATUS)
    {
        return Err(
            "manifest must be a v1 33id-account-aggregation Ed25519 linked-local-only record"
                .into(),
        );
    }
    if let Some(note) = manifest.get("note") {
        if note.as_str() != Some(ACCOUNT_NOTE) {
            return Err("manifest note is not the canonical disclaimer (fail-closed)".into());
        }
    }
    let account_id = identity_id_for(&account_root.public.public_key);
    if get_str("accountId") != Some(account_id.as_str())
        || get_str("accountPublicKey")
            != Some(base64url_nopad(&account_root.public.public_key).as_str())
    {
        return Err(
            "manifest was not issued by this account root; only the account holder can approve it"
                .into(),
        );
    }
    let nonce = get_str("nonce").ok_or("manifest nonce missing")?;
    if base64url_decode_canonical(nonce, 32).is_none() {
        return Err("manifest nonce must be canonical base64url (32 bytes)".into());
    }
    let issued = manifest
        .get("issuedAtEpoch")
        .and_then(|v| v.as_i64())
        .ok_or("manifest issuedAtEpoch missing")?;
    let expires = manifest
        .get("expiresAtEpoch")
        .and_then(|v| v.as_i64())
        .ok_or("manifest expiresAtEpoch missing")?;
    if get_str("issuedAt") != Some(iso8601_utc(issued).as_str())
        || get_str("expiresAt") != Some(iso8601_utc(expires).as_str())
    {
        return Err("manifest issuedAt/expiresAt do not match their epochs".into());
    }
    if issued > now_epoch || now_epoch >= expires {
        return Err("manifest is not currently valid; refusing to approve it".into());
    }
    if expires - issued > MAX_TTL_SEC {
        return Err("manifest window exceeds the maximum TTL".into());
    }
    let enrollments = manifest
        .get("enrollments")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or("manifest enrollments must be a non-empty array")?;
    let mut last_index: Option<usize> = None;
    let mut approved_projects: Vec<&str> = Vec::new();
    for enrollment in enrollments {
        let project = enrollment
            .get("project")
            .and_then(|v| v.as_str())
            .ok_or("enrollment project missing")?;
        let index = PROJECT_ORDER
            .iter()
            .position(|p| *p == project)
            .ok_or("enrollment project outside four-project scope")?;
        if last_index.is_some_and(|last| index <= last) {
            return Err("enrollments must be unique and in canonical project order".into());
        }
        last_index = Some(index);
        approved_projects.push(project);
        // Re-verify announcement + link consent against the manifest
        // account/nonce/window, exactly as the assemble countersign.
        verify_enrollment_value(
            enrollment,
            &VerifiedInvite {
                account_id: account_id.clone(),
                account_public_key: account_root.public.public_key,
                project: project.to_string(),
                subject_kind: subject_for(project).unwrap_or_default().to_string(),
                nonce: nonce.to_string(),
                issued_at_epoch: issued,
                expires_at_epoch: expires,
            },
            now_epoch,
        )?;
    }
    // Root signature over the exact enrollment list (deviceApproval
    // enrollments were refused above, so bindings are "-").
    let mut payload_lines = vec![
        "33id-account-aggregation-v1".to_string(),
        account_id.clone(),
        ACCOUNT_STATUS.to_string(),
        nonce.to_string(),
        issued.to_string(),
        expires.to_string(),
    ];
    for e in enrollments {
        let a = &e["announcement"];
        let capabilities: Vec<&str> = a["capabilities"]
            .as_array()
            .map(|caps| caps.iter().filter_map(|c| c.as_str()).collect())
            .unwrap_or_default();
        payload_lines.push(
            [
                e["project"].as_str().unwrap_or_default().to_string(),
                e["subjectKind"].as_str().unwrap_or_default().to_string(),
                e["identityId"].as_str().unwrap_or_default().to_string(),
                e["publicKey"].as_str().unwrap_or_default().to_string(),
                a["nonce"].as_str().unwrap_or_default().to_string(),
                capabilities.join(","),
                a["expiresAtEpoch"].as_i64().unwrap_or_default().to_string(),
                "-".to_string(),
                "-".to_string(),
                e["linkSignature"].as_str().unwrap_or_default().to_string(),
            ]
            .join("|"),
        );
    }
    let aggregation_payload = payload_lines.join("\n");
    let signature_str =
        get_str("signature").ok_or("manifest signature missing (unsigned claims fail closed)")?;
    let signature: [u8; 64] = base64url_decode_canonical(signature_str, 64)
        .and_then(|v| v.try_into().ok())
        .ok_or("manifest signature must be canonical base64url (64 bytes)")?;
    if !Identity::verify_strict(
        &account_root.public.public_key,
        aggregation_payload.as_bytes(),
        &signature,
    ) {
        return Err(
            "manifest signature verification failed; refusing to approve a manifest this root did not sign as presented"
                .into(),
        );
    }
    let remaining = expires - now_epoch;
    let ttl = ttl_sec.unwrap_or(remaining);
    if ttl <= 0 || ttl > MAX_TTL_SEC {
        return Err(format!("ttl_sec must be 1..={MAX_TTL_SEC}"));
    }
    if ttl > remaining {
        return Err(format!(
            "ttl_sec {ttl} outlives the manifest ({remaining}s remain); holder approval cannot outlive the manifest"
        ));
    }
    let mut consent_nonce = random_nonce();
    while consent_nonce == nonce
        || enrollments
            .iter()
            .any(|e| e["announcement"]["nonce"].as_str() == Some(consent_nonce.as_str()))
    {
        consent_nonce = random_nonce();
    }
    let manifest_digest = base64url_nopad(&Sha256::digest(
        [
            "33id-account-aggregation-manifest-v1",
            aggregation_payload.as_str(),
            signature_str,
        ]
        .join("\n")
        .as_bytes(),
    ));
    let consent_expires = now_epoch + ttl;
    let consent_payload = [
        "33id-account-holder-consent-v1".to_string(),
        account_id.clone(),
        HOLDER_CONSENT_SCOPE.to_string(),
        HOLDER_CONSENT_STATUS.to_string(),
        nonce.to_string(),
        manifest_digest.clone(),
        approved_projects.join(","),
        consent_nonce.clone(),
        now_epoch.to_string(),
        consent_expires.to_string(),
    ]
    .join("\n");
    let mut approved = manifest.clone();
    let obj = approved
        .as_object_mut()
        .ok_or("manifest must be an object")?;
    obj.insert(
        "holderConsent".to_string(),
        serde_json::json!({
            "version": 1,
            "kind": HOLDER_CONSENT_KIND,
            "algorithm": "Ed25519",
            "accountId": account_id,
            "accountPublicKey": base64url_nopad(&account_root.public.public_key),
            "scope": HOLDER_CONSENT_SCOPE,
            "status": HOLDER_CONSENT_STATUS,
            "manifestNonce": nonce,
            "manifestDigest": manifest_digest,
            "approvedProjects": approved_projects,
            "nonce": consent_nonce,
            "issuedAt": iso8601_utc(now_epoch),
            "expiresAt": iso8601_utc(consent_expires),
            "issuedAtEpoch": now_epoch,
            "expiresAtEpoch": consent_expires,
            "signature": base64url_nopad(&account_root.sign(consent_payload.as_bytes())),
            "note": HOLDER_CONSENT_NOTE,
        }),
    );
    obj.insert(
        "note".to_string(),
        serde_json::Value::String(ACCOUNT_NOTE_HOLDER_APPROVED.to_string()),
    );
    Ok(approved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Username;
    use crate::peer_identity::base64url_decode_canonical;

    fn identity(name: &str) -> Identity {
        Identity::generate(Username::new(name.to_string()).unwrap())
    }

    fn sig_bytes(v: &serde_json::Value, field: &str) -> [u8; 64] {
        base64url_decode_canonical(v[field].as_str().unwrap(), 64)
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn awenet_manifest_is_linked_local_only_with_others_missing() {
        let root = identity("account-root");
        let peer = identity("awenet-peer");
        let m =
            build_awenet_account_manifest(&root, &peer, &["relay"], 1_800_000_000, 3600).unwrap();
        assert_eq!(m["kind"], "33id-account-aggregation");
        assert_eq!(m["status"], "linked-local-only");
        assert_eq!(m["note"], ACCOUNT_NOTE);
        assert_eq!(m["accountId"], identity_id_for(&root.public.public_key));
        assert_eq!(m["enrollments"].as_array().unwrap().len(), 1);
        assert_eq!(m["enrollments"][0]["project"], "AWENET");
        assert_eq!(m["enrollments"][0]["subjectKind"], "awenet-peer");
        assert_eq!(
            m["enrollments"][0]["announcement"]["status"],
            "local-unapproved"
        );
        // Honest absence: the other three programs are missing, never
        // rendered as enrolled/approved.
        assert_eq!(
            missing_projects(&m),
            vec!["AWEOS", "AWE_OS_Cellkernel", "33ID-"]
        );
        // No approval/authentication claim anywhere in the record.
        let text = m.to_string();
        assert!(!text.contains("approvedCount"));
        assert!(!text.contains("\"approved\""));
        assert!(!text.contains("authenticated"));
    }

    #[test]
    fn both_signature_sides_verify_and_tampering_fails() {
        let root = identity("account-root");
        let peer = identity("awenet-peer");
        let m = build_awenet_account_manifest(&root, &peer, &[], 1_800_000_000, 3600).unwrap();
        let e = &m["enrollments"][0];
        // Consent side: enrollment key signed the link payload.
        let link_payload = [
            "33id-account-link-v1",
            m["accountId"].as_str().unwrap(),
            "AWENET",
            e["identityId"].as_str().unwrap(),
            m["nonce"].as_str().unwrap(),
            "1800000000",
            "1800003600",
        ]
        .join("\n");
        assert!(Identity::verify_strict(
            &peer.public.public_key,
            link_payload.as_bytes(),
            &sig_bytes(e, "linkSignature"),
        ));
        // Claiming side: account root signed the enrollment list.
        let a = &e["announcement"];
        let payload = [
            "33id-account-aggregation-v1".to_string(),
            m["accountId"].as_str().unwrap().to_string(),
            "linked-local-only".to_string(),
            m["nonce"].as_str().unwrap().to_string(),
            "1800000000".to_string(),
            "1800003600".to_string(),
            [
                "AWENET",
                "awenet-peer",
                e["identityId"].as_str().unwrap(),
                e["publicKey"].as_str().unwrap(),
                a["nonce"].as_str().unwrap(),
                "",
                a["expiresAtEpoch"].as_i64().unwrap().to_string().as_str(),
                "-",
                "-",
                e["linkSignature"].as_str().unwrap(),
            ]
            .join("|"),
        ]
        .join("\n");
        assert!(Identity::verify_strict(
            &root.public.public_key,
            payload.as_bytes(),
            &sig_bytes(&m, "signature"),
        ));
        // A different root cannot claim this enrollment: consent names
        // the original account, and the list signature is the root's.
        let impostor = identity("impostor-root");
        assert!(!Identity::verify_strict(
            &impostor.public.public_key,
            payload.as_bytes(),
            &sig_bytes(&m, "signature"),
        ));
    }

    #[test]
    fn same_key_enrolled_in_two_projects_is_allowed() {
        // The intended interop case: one key holding both an AWENET
        // peer and an AWEOS device announcement under one account.
        let root = identity("account-root");
        let key = identity("shared-key");
        let awenet = build_announcement(&key, &[], 1_800_000_000, 3600).unwrap();
        // AWEOS-shaped announcement for the same key, signed directly
        // (build_announcement is AWENET-shaped).
        let identity_id = identity_id_for(&key.public.public_key);
        let mut raw_nonce = [0u8; 32];
        OsRng.fill_bytes(&mut raw_nonce);
        let nonce = base64url_nopad(&raw_nonce);
        let payload = [
            "33id-peer-announcement-v1".to_string(),
            identity_id.clone(),
            "AWEOS".to_string(),
            "aweos-device".to_string(),
            "local-unapproved".to_string(),
            nonce.clone(),
            String::new(),
            "1800000000".to_string(),
            "1800003600".to_string(),
        ]
        .join("\n");
        let aweos = serde_json::json!({
            "version": 1,
            "kind": "33id-peer-identity-announcement",
            "algorithm": "Ed25519",
            "identityId": identity_id,
            "publicKey": base64url_nopad(&key.public.public_key),
            "project": "AWEOS",
            "subjectKind": "aweos-device",
            "status": "local-unapproved",
            "capabilities": [],
            "nonce": nonce,
            "issuedAt": iso8601_utc(1_800_000_000),
            "expiresAt": iso8601_utc(1_800_003_600),
            "issuedAtEpoch": 1_800_000_000,
            "expiresAtEpoch": 1_800_003_600,
            "signature": base64url_nopad(&key.sign(payload.as_bytes())),
            "note": crate::peer_identity::ANNOUNCEMENT_NOTE,
        });
        let m = build_account_manifest(
            &root,
            &[
                Enrollment {
                    project: "AWENET",
                    identity: &key,
                    announcement: awenet,
                    device_approval: None,
                },
                Enrollment {
                    project: "AWEOS",
                    identity: &key,
                    announcement: aweos,
                    device_approval: None,
                },
            ],
            1_800_000_000,
            3600,
        )
        .unwrap();
        assert_eq!(missing_projects(&m), vec!["AWE_OS_Cellkernel", "33ID-"]);
        // Out-of-order enrollments fail closed.
        let awenet = build_announcement(&key, &[], 1_800_000_000, 3600).unwrap();
        assert!(build_account_manifest(
            &root,
            &[
                Enrollment {
                    project: "AWEOS",
                    identity: &key,
                    announcement: m["enrollments"][1]["announcement"].clone(),
                    device_approval: None,
                },
                Enrollment {
                    project: "AWENET",
                    identity: &key,
                    announcement: awenet,
                    device_approval: None,
                },
            ],
            1_800_000_000,
            3600,
        )
        .is_err());
    }

    #[test]
    fn fails_closed_on_bad_enrollments() {
        let root = identity("account-root");
        let peer = identity("awenet-peer");
        let other = identity("other-peer");
        let announcement = || build_announcement(&peer, &[], 1_800_000_000, 3600).unwrap();
        let enrollment = |project, identity, announcement| Enrollment {
            project,
            identity,
            announcement,
            device_approval: None,
        };
        // Unknown project (outside four-project scope).
        assert!(build_account_manifest(
            &root,
            &[enrollment("AWESearch", &peer, announcement())],
            1_800_000_000,
            3600
        )
        .is_err());
        // Duplicate project.
        assert!(build_account_manifest(
            &root,
            &[
                enrollment("AWENET", &peer, announcement()),
                enrollment("AWENET", &peer, announcement()),
            ],
            1_800_000_000,
            3600
        )
        .is_err());
        // Announcement key is not the enrollment key (claiming another
        // identity fails closed).
        assert!(build_account_manifest(
            &root,
            &[enrollment("AWENET", &other, announcement())],
            1_800_000_000,
            3600
        )
        .is_err());
        // Manifest outliving the announcement.
        assert!(build_account_manifest(
            &root,
            &[enrollment("AWENET", &peer, announcement())],
            1_800_000_000,
            7200
        )
        .is_err());
        // deviceApproval on a non-AWEOS enrollment.
        let mut e = enrollment("AWENET", &peer, announcement());
        e.device_approval = Some(serde_json::json!({"request": {}}));
        assert!(build_account_manifest(&root, &[e], 1_800_000_000, 3600).is_err());
        // Empty / over-long TTL.
        assert!(build_account_manifest(&root, &[], 1_800_000_000, 3600).is_err());
        assert!(build_awenet_account_manifest(&root, &peer, &[], 1_800_000_000, 0).is_err());
        assert!(
            build_awenet_account_manifest(&root, &peer, &[], 1_800_000_000, MAX_TTL_SEC + 1)
                .is_err()
        );
    }

    // Announcement for an arbitrary project, signed directly
    // (build_announcement is AWENET-shaped).
    fn announcement_for(
        key: &Identity,
        project: &str,
        issued: i64,
        expires: i64,
    ) -> serde_json::Value {
        let subject = subject_for(project).unwrap();
        let identity_id = identity_id_for(&key.public.public_key);
        let nonce = random_nonce();
        let payload = [
            "33id-peer-announcement-v1".to_string(),
            identity_id.clone(),
            project.to_string(),
            subject.to_string(),
            "local-unapproved".to_string(),
            nonce.clone(),
            String::new(),
            issued.to_string(),
            expires.to_string(),
        ]
        .join("\n");
        serde_json::json!({
            "version": 1,
            "kind": "33id-peer-identity-announcement",
            "algorithm": "Ed25519",
            "identityId": identity_id,
            "publicKey": base64url_nopad(&key.public.public_key),
            "project": project,
            "subjectKind": subject,
            "status": "local-unapproved",
            "capabilities": [],
            "nonce": nonce,
            "issuedAt": iso8601_utc(issued),
            "expiresAt": iso8601_utc(expires),
            "issuedAtEpoch": issued,
            "expiresAtEpoch": expires,
            "signature": base64url_nopad(&key.sign(payload.as_bytes())),
            "note": crate::peer_identity::ANNOUNCEMENT_NOTE,
        })
    }

    #[test]
    fn exchange_round_trip_enrolls_awenet_and_aweos_in_one_manifest() {
        let root = identity("account-root");
        let peer = identity("awenet-peer");
        let aweos = identity("aweos-device");
        let issued = 1_800_000_000;
        let (invite, holder) =
            create_awenet_invite_with_holder(&root, &peer, "AWEOS", &["storage"], issued, 1800)
                .unwrap();
        assert_eq!(invite["status"], "linked-local-only");
        assert_eq!(invite["note"], INVITE_NOTE);
        assert_eq!(holder["project"], "AWENET");
        let verified = verify_enrollment_invite(&invite, issued).unwrap();
        assert_eq!(verified.project, "AWEOS");
        // Invited AWEOS device consents with a covering announcement.
        let ann = announcement_for(&aweos, "AWEOS", issued - 60, issued + 3600);
        let bundle = create_enrollment_bundle(&aweos, &ann, &invite, issued + 1).unwrap();
        assert_eq!(bundle["note"], BUNDLE_NOTE);
        assert_eq!(
            verify_enrollment_bundle(&bundle, &invite, issued + 1).unwrap(),
            bundle["enrollment"]
        );
        let manifest =
            assemble_account_manifest(&root, &invite, &bundle, &[holder], issued + 2).unwrap();
        assert_eq!(manifest["status"], "linked-local-only");
        assert_eq!(manifest["nonce"], invite["nonce"]);
        let projects: Vec<&str> = manifest["enrollments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["project"].as_str().unwrap())
            .collect();
        assert_eq!(projects, vec!["AWENET", "AWEOS"]);
        assert_eq!(
            missing_projects(&manifest),
            vec!["AWE_OS_Cellkernel", "33ID-"]
        );
        // Root countersignature verifies over the canonical payload.
        let mut lines = vec![
            "33id-account-aggregation-v1".to_string(),
            manifest["accountId"].as_str().unwrap().to_string(),
            "linked-local-only".to_string(),
            manifest["nonce"].as_str().unwrap().to_string(),
            issued.to_string(),
            (issued + 1800).to_string(),
        ];
        for e in manifest["enrollments"].as_array().unwrap() {
            let a = &e["announcement"];
            let caps: Vec<&str> = a["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|c| c.as_str())
                .collect();
            lines.push(
                [
                    e["project"].as_str().unwrap(),
                    e["subjectKind"].as_str().unwrap(),
                    e["identityId"].as_str().unwrap(),
                    e["publicKey"].as_str().unwrap(),
                    a["nonce"].as_str().unwrap(),
                    &caps.join(","),
                    &a["expiresAtEpoch"].as_i64().unwrap().to_string(),
                    "-",
                    "-",
                    e["linkSignature"].as_str().unwrap(),
                ]
                .join("|"),
            );
        }
        assert!(Identity::verify_strict(
            &root.public.public_key,
            lines.join("\n").as_bytes(),
            &sig_bytes(&manifest, "signature"),
        ));
        let text = manifest.to_string();
        assert!(!text.contains("approvedCount"));
        assert!(!text.contains("authenticated"));
    }

    #[test]
    fn exchange_refusals_fail_closed() {
        let root = identity("account-root");
        let peer = identity("awenet-peer");
        let aweos = identity("aweos-device");
        let impostor = identity("impostor");
        let issued = 1_800_000_000;
        // Inviting AWENET from AWENET / unknown project.
        assert!(
            create_awenet_invite_with_holder(&root, &peer, "AWENET", &[], issued, 1800).is_err()
        );
        assert!(create_enrollment_invite(&root, "AWESearch", issued, 1800).is_err());
        let (invite, holder) =
            create_awenet_invite_with_holder(&root, &peer, "AWEOS", &[], issued, 1800).unwrap();
        let ann = announcement_for(&aweos, "AWEOS", issued - 60, issued + 3600);
        // Forged invite signature: no consent.
        let mut forged = invite.clone();
        forged["signature"] = serde_json::json!(base64url_nopad(&impostor.sign(b"forged")));
        assert!(create_enrollment_bundle(&aweos, &ann, &forged, issued).is_err());
        // Approval-claiming invite: no consent.
        let mut approved = invite.clone();
        approved["status"] = serde_json::json!("approved");
        assert!(verify_enrollment_invite(&approved, issued).is_err());
        // Expired invite: no consent.
        assert!(create_enrollment_bundle(&aweos, &ann, &invite, issued + 1800).is_err());
        // Announcement issued after the invite window opens.
        let late = announcement_for(&aweos, "AWEOS", issued + 10, issued + 3600);
        assert!(create_enrollment_bundle(&aweos, &late, &invite, issued + 20).is_err());
        // Announcement key is not the consenting key.
        assert!(create_enrollment_bundle(&impostor, &ann, &invite, issued).is_err());
        let bundle = create_enrollment_bundle(&aweos, &ann, &invite, issued).unwrap();
        // Tampered bundle consent.
        let mut tampered = bundle.clone();
        let sig = tampered["enrollment"]["linkSignature"]
            .as_str()
            .unwrap()
            .to_string();
        tampered["enrollment"]["linkSignature"] = serde_json::json!(format!(
            "{}{}",
            if sig.starts_with('A') { "B" } else { "A" },
            &sig[1..]
        ));
        assert!(verify_enrollment_bundle(&tampered, &invite, issued).is_err());
        // Bundle carrying deviceApproval: countersign path refuses.
        let mut with_approval = bundle.clone();
        with_approval["enrollment"]["deviceApproval"] = serde_json::json!({"request": {}});
        assert!(verify_enrollment_bundle(&with_approval, &invite, issued).is_err());
        // Duplicate project in assembly.
        assert!(assemble_account_manifest(
            &root,
            &invite,
            &bundle,
            &[bundle["enrollment"].clone()],
            issued
        )
        .is_err());
        // Another root cannot countersign this invite.
        assert!(assemble_account_manifest(&impostor, &invite, &bundle, &[holder], issued).is_err());
    }
    #[test]
    fn holder_consent_approves_own_manifest_and_binds_digest() {
        use sha2::{Digest, Sha256};
        let root = identity("account-root");
        let peer = identity("awenet-peer");
        let now = 1_800_000_000;
        let m = build_awenet_account_manifest(&root, &peer, &["relay"], now, 3600).unwrap();
        let approved = approve_account_manifest(&root, &m, now + 10, Some(600)).unwrap();
        assert_eq!(approved["status"], "linked-local-only");
        assert_eq!(approved["note"], ACCOUNT_NOTE_HOLDER_APPROVED);
        let c = &approved["holderConsent"];
        assert_eq!(c["kind"], HOLDER_CONSENT_KIND);
        assert_eq!(c["scope"], HOLDER_CONSENT_SCOPE);
        assert_eq!(c["status"], HOLDER_CONSENT_STATUS);
        assert_eq!(c["note"], HOLDER_CONSENT_NOTE);
        assert_eq!(c["approvedProjects"], serde_json::json!(["AWENET"]));
        assert_eq!(c["manifestNonce"], m["nonce"]);
        assert_eq!(c["issuedAtEpoch"], now + 10);
        assert_eq!(c["expiresAtEpoch"], now + 610);
        assert_ne!(c["nonce"], m["nonce"]);
        // Digest recomputed exactly as the 33ID checker does.
        let e = &m["enrollments"][0];
        let a = &e["announcement"];
        let payload = [
            "33id-account-aggregation-v1".to_string(),
            m["accountId"].as_str().unwrap().to_string(),
            ACCOUNT_STATUS.to_string(),
            m["nonce"].as_str().unwrap().to_string(),
            m["issuedAtEpoch"].to_string(),
            m["expiresAtEpoch"].to_string(),
            [
                e["project"].as_str().unwrap().to_string(),
                e["subjectKind"].as_str().unwrap().to_string(),
                e["identityId"].as_str().unwrap().to_string(),
                e["publicKey"].as_str().unwrap().to_string(),
                a["nonce"].as_str().unwrap().to_string(),
                "relay".to_string(),
                a["expiresAtEpoch"].to_string(),
                "-".to_string(),
                "-".to_string(),
                e["linkSignature"].as_str().unwrap().to_string(),
            ]
            .join("|"),
        ]
        .join("\n");
        let digest = base64url_nopad(&Sha256::digest(
            [
                "33id-account-aggregation-manifest-v1",
                payload.as_str(),
                m["signature"].as_str().unwrap(),
            ]
            .join("\n")
            .as_bytes(),
        ));
        assert_eq!(c["manifestDigest"], digest);
        // Consent signature verifies under the account root only.
        let consent_payload = [
            "33id-account-holder-consent-v1".to_string(),
            c["accountId"].as_str().unwrap().to_string(),
            HOLDER_CONSENT_SCOPE.to_string(),
            HOLDER_CONSENT_STATUS.to_string(),
            c["manifestNonce"].as_str().unwrap().to_string(),
            digest,
            "AWENET".to_string(),
            c["nonce"].as_str().unwrap().to_string(),
            c["issuedAtEpoch"].to_string(),
            c["expiresAtEpoch"].to_string(),
        ]
        .join("\n");
        assert!(Identity::verify_strict(
            &root.public.public_key,
            consent_payload.as_bytes(),
            &sig_bytes(c, "signature"),
        ));
        assert!(!Identity::verify_strict(
            &peer.public.public_key,
            consent_payload.as_bytes(),
            &sig_bytes(c, "signature"),
        ));
        // Default TTL = remaining manifest window, never beyond.
        let full = approve_account_manifest(&root, &m, now + 10, None).unwrap();
        assert_eq!(full["holderConsent"]["expiresAtEpoch"], m["expiresAtEpoch"]);
    }

    #[test]
    fn holder_consent_refuses_foreign_tampered_expired_or_stacked() {
        let root = identity("account-root");
        let peer = identity("awenet-peer");
        let impostor = identity("impostor-root");
        let now = 1_800_000_000;
        let m = build_awenet_account_manifest(&root, &peer, &[], now, 3600).unwrap();
        // Another root cannot approve this account's manifest.
        assert!(approve_account_manifest(&impostor, &m, now, None).is_err());
        // Tampered enrollment list breaks re-verification/root signature.
        let mut tampered = m.clone();
        tampered["enrollments"][0]["announcement"]["capabilities"] = serde_json::json!(["admin"]);
        assert!(approve_account_manifest(&root, &tampered, now, None).is_err());
        // Unknown field / upgraded status fail closed.
        let mut extra = m.clone();
        extra["approved"] = serde_json::json!(true);
        assert!(approve_account_manifest(&root, &extra, now, None).is_err());
        let mut upgraded = m.clone();
        upgraded["status"] = serde_json::json!("approved");
        assert!(approve_account_manifest(&root, &upgraded, now, None).is_err());
        // Expired manifest and consent outliving the manifest refuse.
        assert!(approve_account_manifest(&root, &m, now + 3600, None).is_err());
        assert!(approve_account_manifest(&root, &m, now, Some(3601)).is_err());
        assert!(approve_account_manifest(&root, &m, now, Some(0)).is_err());
        // No stacking a second consent.
        let approved = approve_account_manifest(&root, &m, now, None).unwrap();
        assert!(approve_account_manifest(&root, &approved, now, None).is_err());
    }
}
