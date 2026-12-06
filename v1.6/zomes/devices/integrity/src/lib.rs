//! Flowsta Identity DNA v1.6 - devices integrity zome.
//!
//! Three public records that let a device prove its standing without the
//! API (planning/DEVICE_CERTIFICATES_0_7.md § 4):
//!
//!   - `EnrollmentKey`: identity I has an enrollment key E from `effective_at`.
//!     The first record for an identity takes effect at once; every later one
//!     seven days after it was created (the delay that stops a thief holding
//!     one device from making their phrase the key). A later record names the
//!     one before it, which is how validation knows it is not the first.
//!   - `EnrollmentCancelled`: a record above cancelled before it took effect.
//!   - `DeviceRemoved`: identity I removed the device whose key hashes to
//!     `device_hash`, at `at`; signed by I, by an enrollment key in force, or
//!     by another device with its certificate attached. A permanent tombstone.
//!
//! What this publishes: that I has an enrollment key, that I removed *a*
//! device at a time. Never a device's key in the clear, never a device count
//! (§ 7, the pseudonymity rule). Certificates are never written here.
//!
//! Statements are the 1.6.0 registry statements, carried over as they are,
//! so the Vault's builders and the API's checks keep working; keys inside
//! them are spelled as standard base64 of the 32 core bytes, times in Unix
//! milliseconds:
//!   flowsta-enrollment-register:v1:<I>:<E>:<created_at>        signed by I
//!   flowsta-enrollment-cancel:v1:<I>:<E>:<at>                  signed by I
//!   flowsta-device-register:v1:<I>:<C>:<install_id>:<capabilities>:<issued_at>   the certificate, signed by I (+ E or a co-signer)
//!   flowsta-device-removed:v1:<I>:<device_hash hex>:<at>       signed by I, E or C
//! The removal statement is new: it names the device by hash, since the
//! record must not carry the key.
//!
//! v1.6 keeps v1.5's statements and adds what makes the rules hold against
//! a writer with a coordinator, or a conductor, of their own:
//!   - A record is checked wherever it is stored: as an entry, and as the
//!     record itself, so "a valid record" always means these rules ran.
//!   - A record fetched by a rule is read as the kind it was written as,
//!     never as another kind that happens to decode.
//!   - No record is updated or deleted, and no link is removed.
//!   - A removal is indexed under the identity and the device together, so
//!     a removal one identity signs says nothing about another's device.
//!
//! Validation decides what it can decide deterministically: signatures,
//! the delay rule through the `previous` chain, cancellation before effect,
//! a certificate's own signature. What needs a lookup (is E in force at
//! `at`; is the co-signing device itself removed) is the verifier rule in
//! the readers (§ 6), built on `get_*` in the coordinator.
use base64::Engine;
use hdi::prelude::*;
use sha2::{Digest, Sha256};

pub const ENROLLMENT_PREFIX: &str = "flowsta-enrollment-register:v1:";
pub const ENROLLMENT_CANCEL_PREFIX: &str = "flowsta-enrollment-cancel:v1:";
pub const REGISTER_PREFIX: &str = "flowsta-device-register:v1:";
pub const REMOVED_PREFIX: &str = "flowsta-device-removed:v1:";
pub const SEVEN_DAYS_MS: i64 = 7 * 24 * 60 * 60 * 1000;

// ── Entry types ─────────────────────────────────────────────────────

#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentKey {
    /// The identity (its network key; the DID's key).
    pub identity: AgentPubKey,
    /// The enrollment key's public half (32 bytes).
    pub enrollment_key: Vec<u8>,
    /// When the record was made (Unix ms); the time inside the statement.
    pub created_at: i64,
    /// When it takes effect: `created_at` for the identity's first record,
    /// `created_at + 7 days` for every later one.
    pub effective_at: i64,
    /// The identity's previous EnrollmentKey record, when this is not the
    /// first (the chain validation walks).
    pub previous: Option<ActionHash>,
    /// I's Ed25519 signature over the enrollment statement (64 bytes).
    pub identity_signature: Vec<u8>,
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentCancelled {
    pub identity: AgentPubKey,
    /// The EnrollmentKey record this cancels.
    pub enrollment_record: ActionHash,
    pub enrollment_key: Vec<u8>,
    /// Unix ms; must be before the record's `effective_at`.
    pub at: i64,
    /// I's signature over the cancel statement.
    pub identity_signature: Vec<u8>,
}

/// A device certificate as the 1.6.0 registration statement with its
/// signatures: presented, never written on its own; attached to a removal
/// a device signs.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct DeviceCertificate {
    pub identity: AgentPubKey,
    /// The device key's 32 bytes.
    pub device_key: Vec<u8>,
    pub install_id: String,
    /// Comma-separated, sorted, as in the statement (e.g. "approve,login,read,sign").
    pub capabilities: String,
    pub issued_at: i64,
    pub identity_signature: Vec<u8>,
    /// E's co-signature when an enrollment key was in force at issue.
    pub enrollment_signature: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub enum RemovalSigner {
    /// Signed by the identity key (any device, Phase A).
    Identity,
    /// Signed by the enrollment key of the named EnrollmentKey record.
    Enrollment { enrollment_record: ActionHash },
    /// Signed by a device's key, its certificate attached; the device
    /// becomes public by this act.
    Device { certificate: DeviceCertificate },
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeviceRemoved {
    pub identity: AgentPubKey,
    /// SHA-256 of the removed device key's 32 bytes.
    pub device_hash: Vec<u8>,
    /// Unix ms; authoritative for "in force".
    pub at: i64,
    pub signer: RemovalSigner,
    /// The signer's Ed25519 signature over the removal statement.
    pub signature: Vec<u8>,
}

#[hdk_entry_types]
#[unit_enum(UnitEntryTypes)]
#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum EntryTypes {
    EnrollmentKey(EnrollmentKey),
    EnrollmentCancelled(EnrollmentCancelled),
    DeviceRemoved(DeviceRemoved),
}

#[derive(Serialize, Deserialize)]
#[hdk_link_types]
pub enum LinkTypes {
    /// identity key -> EnrollmentKey record
    IdentityToEnrollmentKeys,
    /// identity key -> EnrollmentCancelled record
    IdentityToCancellations,
    /// identity key -> DeviceRemoved record
    IdentityToRemovals,
    /// SHA-256 of the identity's 32 bytes then the device_hash (as an
    /// ExternalHash) -> DeviceRemoved record: a verifier that was shown an
    /// identity's device looks up that identity's removal of it
    RemovedDeviceIndex,
}

// ── Statements ──────────────────────────────────────────────────────

/// Standard base64 of a key's 32 core bytes, as the Vault and the API spell keys in statements.
pub fn key32(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// SHA-256 of a device key's 32 bytes: how a removal names the device.
pub fn device_hash_of(device_key_32: &[u8]) -> Vec<u8> {
    Sha256::digest(device_key_32).to_vec()
}

pub fn enrollment_statement(identity: &AgentPubKey, enrollment_key: &[u8], created_at: i64) -> String {
    format!("{ENROLLMENT_PREFIX}{}:{}:{}", key32(identity.get_raw_32()), key32(enrollment_key), created_at)
}

pub fn enrollment_cancel_statement(identity: &AgentPubKey, enrollment_key: &[u8], at: i64) -> String {
    format!("{ENROLLMENT_CANCEL_PREFIX}{}:{}:{}", key32(identity.get_raw_32()), key32(enrollment_key), at)
}

pub fn certificate_statement(c: &DeviceCertificate) -> String {
    format!(
        "{REGISTER_PREFIX}{}:{}:{}:{}:{}",
        key32(c.identity.get_raw_32()),
        key32(&c.device_key),
        c.install_id,
        c.capabilities,
        c.issued_at
    )
}

pub fn removal_statement(identity: &AgentPubKey, device_hash: &[u8], at: i64) -> String {
    format!("{REMOVED_PREFIX}{}:{}:{}", key32(identity.get_raw_32()), hex(device_hash), at)
}

/// The link base a removal is indexed under: the identity and the device
/// together. `None` unless the device hash is 32 bytes.
pub fn removed_device_base(identity: &AgentPubKey, device_hash: &[u8]) -> Option<ExternalHash> {
    if device_hash.len() != 32 {
        return None;
    }
    let mut both = identity.get_raw_32().to_vec();
    both.extend_from_slice(device_hash);
    let mut bytes = Vec::with_capacity(36);
    bytes.extend_from_slice(&[0x84, 0x24, 0x24]);
    bytes.extend_from_slice(&Sha256::digest(&both));
    bytes.push(0x00);
    Some(ExternalHash::from_raw_36(bytes))
}

/// A record's entry as the kind it was written as: `None` when the record
/// did not create an entry of exactly this kind in this zome, whatever its
/// bytes would decode to.
pub fn typed<T>(record: &Record, kind: UnitEntryTypes) -> ExternResult<Option<T>>
where
    T: TryFrom<SerializedBytes, Error = SerializedBytesError>,
{
    let ActionData::Create(create) = &record.action().data else { return Ok(None) };
    let EntryType::App(def) = &create.entry_type else { return Ok(None) };
    let scoped = ScopedEntryDefIndex::try_from(kind)?;
    if def.zome_index != scoped.zome_index || def.entry_index != scoped.zome_type {
        return Ok(None);
    }
    Ok(record.entry().to_app_option::<T>().ok().flatten())
}

/// A raw Ed25519 check against a 32-byte verify key (any DHT location).
pub fn verifies(verify_key_32: &[u8], signature: &[u8], statement: &str) -> ExternResult<bool> {
    if verify_key_32.len() != 32 || signature.len() != 64 {
        return Ok(false);
    }
    let key = AgentPubKey::from_raw_32(verify_key_32.to_vec());
    let sig = Signature::from(<[u8; 64]>::try_from(signature).map_err(|_| wasm_error!("signature length"))?);
    verify_signature_raw(key, sig, statement.as_bytes().to_vec())
}

// ── Validation ──────────────────────────────────────────────────────

#[cfg_attr(not(feature = "integrity"), hdk_extern)]
pub fn validate(op: Op) -> ExternResult<ValidateCallbackResult> {
    match op.flattened::<EntryTypes, LinkTypes>()? {
        // The same rules where the entry is stored and where the record is.
        FlatOp::CreateEntry(OpEntry::CreateEntry { app_entry, .. }) => validate_entry(&app_entry),
        FlatOp::CreateRecord(OpRecord::CreateEntry { app_entry, .. }) => validate_entry(&app_entry),
        FlatOp::Link(OpLink::CreateLink { link_type, action }) => validate_link(link_type, &action.data.base_address, &action.data.target_address),
        FlatOp::CreateRecord(OpRecord::CreateLink { link_type, action }) => validate_link(link_type, &action.data.base_address, &action.data.target_address),

        // None of these records is ever updated; a change is a new record.
        FlatOp::CreateEntry(OpEntry::UpdateEntry { .. })
        | FlatOp::Update(OpUpdate::Entry { .. })
        | FlatOp::Update(OpUpdate::PrivateEntry { .. })
        | FlatOp::CreateRecord(OpRecord::UpdateEntry { .. })
        | FlatOp::CreateRecord(OpRecord::UpdatePrivateEntry { .. }) => invalid("device records cannot be updated"),
        // These records are public.
        FlatOp::CreateRecord(OpRecord::CreatePrivateEntry { .. }) => invalid("device records are public"),

        // A removal is a permanent tombstone; an enrollment record is
        // history. A delete of something that is not this zome's (a
        // capability grant) is not ours to refuse.
        FlatOp::Delete(OpDelete { action }) => validate_delete(&action.data.deletes_address),
        FlatOp::CreateRecord(OpRecord::DeleteEntry { action }) => validate_delete(&action.data.deletes_address),
        FlatOp::Link(OpLink::DeleteLink { .. }) => invalid("device record links cannot be removed"),
        FlatOp::CreateRecord(OpRecord::DeleteLink { action }) => match &must_get_action(action.data.link_add_address.clone())?.action().data {
            ActionData::CreateLink(link) if link.zome_index == zome_info()?.id => invalid("device record links cannot be removed"),
            _ => Ok(ValidateCallbackResult::Valid),
        },
        _ => Ok(ValidateCallbackResult::Valid),
    }
}

fn validate_entry(entry: &EntryTypes) -> ExternResult<ValidateCallbackResult> {
    match entry {
        EntryTypes::EnrollmentKey(e) => validate_enrollment_key(e),
        EntryTypes::EnrollmentCancelled(e) => validate_enrollment_cancelled(e),
        EntryTypes::DeviceRemoved(e) => validate_device_removed(e),
    }
}

fn validate_delete(deleted: &ActionHash) -> ExternResult<ValidateCallbackResult> {
    match &must_get_action(deleted.clone())?.action().data {
        ActionData::Create(CreateData { entry_type: EntryType::App(def), .. }) | ActionData::Update(UpdateData { entry_type: EntryType::App(def), .. }) if def.zome_index == zome_info()?.id => {
            invalid("device records cannot be deleted")
        }
        _ => Ok(ValidateCallbackResult::Valid),
    }
}

/// A link points at the kind of record it is for and starts from what
/// that record names.
fn validate_link(link_type: LinkTypes, base: &AnyLinkableHash, target: &AnyLinkableHash) -> ExternResult<ValidateCallbackResult> {
    let target = match ActionHash::try_from(target.clone()) {
        Ok(h) => h,
        Err(_) => return invalid("a device record link must point at a record"),
    };
    let record = must_get_valid_record(target)?;
    let expected: Option<Option<AnyLinkableHash>> = match link_type {
        LinkTypes::IdentityToEnrollmentKeys => typed::<EnrollmentKey>(&record, UnitEntryTypes::EnrollmentKey)?.map(|e| Some(e.identity.into())),
        LinkTypes::IdentityToCancellations => typed::<EnrollmentCancelled>(&record, UnitEntryTypes::EnrollmentCancelled)?.map(|e| Some(e.identity.into())),
        LinkTypes::IdentityToRemovals => typed::<DeviceRemoved>(&record, UnitEntryTypes::DeviceRemoved)?.map(|e| Some(e.identity.into())),
        LinkTypes::RemovedDeviceIndex => typed::<DeviceRemoved>(&record, UnitEntryTypes::DeviceRemoved)?.map(|e| removed_device_base(&e.identity, &e.device_hash).map(Into::into)),
    };
    match expected {
        None => invalid("a device record link must point at the kind of record it is for"),
        Some(Some(expected_base)) if &expected_base == base => Ok(ValidateCallbackResult::Valid),
        Some(_) => invalid("a device record link must start from what its record names"),
    }
}

fn invalid(reason: &str) -> ExternResult<ValidateCallbackResult> {
    Ok(ValidateCallbackResult::Invalid(reason.to_string()))
}

/// Valid when: signed by I; `effective_at = created_at` for the identity's
/// first record (no `previous`), else `previous` names the identity's earlier
/// record and `effective_at = created_at + 7 days`, with `created_at` later
/// than the earlier record's.
fn validate_enrollment_key(e: &EnrollmentKey) -> ExternResult<ValidateCallbackResult> {
    if e.enrollment_key.len() != 32 { return invalid("enrollment_key must be 32 bytes"); }
    if e.created_at <= 0 { return invalid("created_at must be a positive timestamp"); }
    let statement = enrollment_statement(&e.identity, &e.enrollment_key, e.created_at);
    if !verifies(e.identity.get_raw_32(), &e.identity_signature, &statement)? {
        return invalid("the enrollment statement is not signed by the identity");
    }
    match &e.previous {
        None => {
            if e.effective_at != e.created_at { return invalid("the first enrollment key takes effect when it is created"); }
        }
        Some(prev_hash) => {
            let prev = must_get_valid_record(prev_hash.clone())?;
            let prev: EnrollmentKey = match typed(&prev, UnitEntryTypes::EnrollmentKey)? {
                Some(p) => p,
                None => return invalid("previous must name an EnrollmentKey record"),
            };
            if prev.identity != e.identity { return invalid("previous must belong to the same identity"); }
            if e.created_at <= prev.created_at { return invalid("a later enrollment key must be created after the previous one"); }
            if Some(e.effective_at) != e.created_at.checked_add(SEVEN_DAYS_MS) { return invalid("a later enrollment key takes effect seven days after it is created"); }
        }
    }
    Ok(ValidateCallbackResult::Valid)
}

/// Valid when: signed by I; `at` is before the named record's `effective_at`;
/// the record belongs to the same identity and the same key.
fn validate_enrollment_cancelled(e: &EnrollmentCancelled) -> ExternResult<ValidateCallbackResult> {
    if e.at <= 0 { return invalid("at must be a positive timestamp"); }
    let record = must_get_valid_record(e.enrollment_record.clone())?;
    let target: EnrollmentKey = match typed(&record, UnitEntryTypes::EnrollmentKey)? {
        Some(t) => t,
        None => return invalid("enrollment_record must name an EnrollmentKey record"),
    };
    if target.identity != e.identity || target.enrollment_key != e.enrollment_key {
        return invalid("a cancellation must name the record's identity and key");
    }
    if e.at >= target.effective_at { return invalid("an enrollment key can only be cancelled before it takes effect"); }
    let statement = enrollment_cancel_statement(&e.identity, &e.enrollment_key, e.at);
    if !verifies(e.identity.get_raw_32(), &e.identity_signature, &statement)? {
        return invalid("the cancel statement is not signed by the identity");
    }
    Ok(ValidateCallbackResult::Valid)
}

/// Valid when: signed by I; or by the enrollment key of a named record of
/// the same identity (whether it is in force at `at` is the readers' rule);
/// or by a device whose attached certificate carries I's signature and whose
/// key signs the removal (whether that device is itself removed is the
/// readers' rule).
fn validate_device_removed(e: &DeviceRemoved) -> ExternResult<ValidateCallbackResult> {
    if e.device_hash.len() != 32 { return invalid("device_hash must be 32 bytes"); }
    if e.at <= 0 { return invalid("at must be a positive timestamp"); }
    let statement = removal_statement(&e.identity, &e.device_hash, e.at);
    match &e.signer {
        RemovalSigner::Identity => {
            if !verifies(e.identity.get_raw_32(), &e.signature, &statement)? {
                return invalid("the removal is not signed by the identity");
            }
        }
        RemovalSigner::Enrollment { enrollment_record } => {
            let record = must_get_valid_record(enrollment_record.clone())?;
            let key: EnrollmentKey = match typed(&record, UnitEntryTypes::EnrollmentKey)? {
                Some(k) => k,
                None => return invalid("enrollment_record must name an EnrollmentKey record"),
            };
            if key.identity != e.identity { return invalid("the enrollment key must belong to the identity"); }
            if e.at < key.effective_at { return invalid("the enrollment key was not yet in force at the removal"); }
            if !verifies(&key.enrollment_key, &e.signature, &statement)? {
                return invalid("the removal is not signed by the enrollment key");
            }
        }
        RemovalSigner::Device { certificate } => {
            if certificate.identity != e.identity { return invalid("the certificate must be the identity's"); }
            if certificate.device_key.len() != 32 { return invalid("certificate device_key must be 32 bytes"); }
            if certificate.install_id.is_empty() || certificate.install_id.len() > 64 || certificate.install_id.contains(':') {
                return invalid("certificate install_id must be 1 to 64 characters without ':'");
            }
            if certificate.capabilities.len() > 64 { return invalid("certificate capabilities too long"); }
            let cert_statement = certificate_statement(certificate);
            if !verifies(e.identity.get_raw_32(), &certificate.identity_signature, &cert_statement)? {
                return invalid("the certificate is not signed by the identity");
            }
            if device_hash_of(&certificate.device_key) == e.device_hash {
                return invalid("a device cannot remove itself");
            }
            if !verifies(&certificate.device_key, &e.signature, &statement)? {
                return invalid("the removal is not signed by the certified device");
            }
        }
    }
    Ok(ValidateCallbackResult::Valid)
}
