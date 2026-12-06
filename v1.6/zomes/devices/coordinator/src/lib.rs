//! Flowsta Identity DNA v1.6 - devices coordinator zome.
//!
//! Writes the three device records (the statements are signed by the Vault
//! app-side, where the identity and enrollment keys live; the conductor's
//! own key only authors) and answers the lookups the verifier rule needs:
//! an identity's enrollment keys and cancellations, its removals, and
//! whether a given device key was removed.
//!
//! v1.6 adds what carrying an identity's records from v1.5 needs. Every
//! write answers with the record already there when the same statement was
//! written before (an identity's devices and any node may each carry the
//! same records), and `carry_removal` writes a removal by the hash of the
//! device's key, which is all a removal ever holds.
//!
//! A reader here trusts nothing it fetched: each record is read as the
//! kind it was written as and its signature is checked again. A removal
//! is looked up for an identity and a device together.
use devices_integrity::*;
use hdk::prelude::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    IntegrityDevices(devices_integrity::EntryTypes),
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RegisterEnrollmentKeyInput {
    pub identity: AgentPubKey,
    pub enrollment_key: Vec<u8>,
    pub created_at: i64,
    /// The identity's previous EnrollmentKey record, when this is not the first.
    pub previous: Option<ActionHash>,
    pub identity_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CancelEnrollmentKeyInput {
    pub identity: AgentPubKey,
    pub enrollment_record: ActionHash,
    pub enrollment_key: Vec<u8>,
    pub at: i64,
    pub identity_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RemoveDeviceInput {
    pub identity: AgentPubKey,
    /// The removed device key's 32 bytes; hashed here, never stored.
    pub device_key: Vec<u8>,
    pub at: i64,
    pub signer: RemovalSigner,
    pub signature: Vec<u8>,
}

/// The enrollment key in force for an identity at a time, resolved by the
/// readers' rule: the effective, uncancelled record with the latest
/// `effective_at` not after `at`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EnrollmentKeyInForce {
    pub record: ActionHash,
    pub enrollment_key: Vec<u8>,
    pub effective_at: i64,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct InForceInput {
    pub identity: AgentPubKey,
    pub at: i64,
}

fn record_hash_from(link: Link) -> Option<ActionHash> {
    ActionHash::try_from(link.target).ok()
}

fn records_linked_from(identity: &AgentPubKey, link_type: LinkTypes) -> ExternResult<Vec<Record>> {
    let base = AgentPubKey::from_raw_32(identity.get_raw_32().to_vec());
    let links = get_links(LinkQuery::try_new(base, link_type)?, GetStrategy::default())?;
    let mut seen: Vec<ActionHash> = Vec::new();
    let mut out = Vec::new();
    for link in links {
        if let Some(hash) = record_hash_from(link) {
            if seen.contains(&hash) {
                continue;
            }
            seen.push(hash.clone());
            if let Some(record) = get(hash, GetOptions::default())? {
                out.push(record);
            }
        }
    }
    Ok(out)
}

/// An enrollment key record that is the identity's, signed by it.
fn enrollment_key_of(record: &Record, identity: &AgentPubKey) -> ExternResult<Option<EnrollmentKey>> {
    let Some(key) = typed::<EnrollmentKey>(record, UnitEntryTypes::EnrollmentKey)? else { return Ok(None) };
    let signed = key.identity == *identity && verifies(key.identity.get_raw_32(), &key.identity_signature, &enrollment_statement(&key.identity, &key.enrollment_key, key.created_at))?;
    Ok(signed.then_some(key))
}

/// Where an identity's links start: its key re-derived for this DNA's
/// location bytes, so a key from any context finds the same base.
fn identity_base(identity: &AgentPubKey) -> AgentPubKey {
    AgentPubKey::from_raw_32(identity.get_raw_32().to_vec())
}

/// The record among `records` whose entry is `entry`, if one is.
fn already<T>(records: Vec<Record>, entry: &T) -> Option<ActionHash>
where
    T: TryFrom<SerializedBytes, Error = SerializedBytesError> + PartialEq,
{
    records.into_iter().find(|r| r.entry().to_app_option::<T>().ok().flatten().as_ref() == Some(entry)).map(|r| r.action_address().clone())
}

#[hdk_extern]
pub fn register_enrollment_key(input: RegisterEnrollmentKeyInput) -> ExternResult<ActionHash> {
    let effective_at = match input.previous {
        None => input.created_at,
        Some(_) => input.created_at.checked_add(SEVEN_DAYS_MS).ok_or(wasm_error!("created_at is not a time"))?,
    };
    let entry = EnrollmentKey {
        identity: identity_base(&input.identity),
        enrollment_key: input.enrollment_key,
        created_at: input.created_at,
        effective_at,
        previous: input.previous,
        identity_signature: input.identity_signature,
    };
    if let Some(hash) = already(get_enrollment_keys(entry.identity.clone())?, &entry) {
        return Ok(hash);
    }
    let hash = create_entry(&EntryZomes::IntegrityDevices(EntryTypes::EnrollmentKey(entry.clone())))?;
    create_link(entry.identity.clone(), hash.clone(), LinkTypes::IdentityToEnrollmentKeys, ())?;
    Ok(hash)
}

#[hdk_extern]
pub fn cancel_enrollment_key(input: CancelEnrollmentKeyInput) -> ExternResult<ActionHash> {
    let entry = EnrollmentCancelled {
        identity: identity_base(&input.identity),
        enrollment_record: input.enrollment_record,
        enrollment_key: input.enrollment_key,
        at: input.at,
        identity_signature: input.identity_signature,
    };
    if let Some(hash) = already(get_enrollment_cancellations(entry.identity.clone())?, &entry) {
        return Ok(hash);
    }
    let hash = create_entry(&EntryZomes::IntegrityDevices(EntryTypes::EnrollmentCancelled(entry.clone())))?;
    create_link(entry.identity.clone(), hash.clone(), LinkTypes::IdentityToCancellations, ())?;
    Ok(hash)
}

#[hdk_extern]
pub fn remove_device(input: RemoveDeviceInput) -> ExternResult<ActionHash> {
    if input.device_key.len() != 32 {
        return Err(wasm_error!("device_key must be 32 bytes"));
    }
    write_removal(DeviceRemoved {
        identity: identity_base(&input.identity),
        device_hash: device_hash_of(&input.device_key),
        at: input.at,
        signer: input.signer,
        signature: input.signature,
    })
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CarryRemovalInput {
    pub identity: AgentPubKey,
    /// SHA-256 of the removed device key's 32 bytes, as the record being
    /// carried holds it.
    pub device_hash: Vec<u8>,
    pub at: i64,
    /// For a removal an enrollment key signed: that key's record on this
    /// network.
    pub signer: RemovalSigner,
    pub signature: Vec<u8>,
}

/// Writes a removal that was made on an earlier version of this network,
/// as it was signed there.
#[hdk_extern]
pub fn carry_removal(input: CarryRemovalInput) -> ExternResult<ActionHash> {
    if input.device_hash.len() != 32 {
        return Err(wasm_error!("device_hash must be 32 bytes"));
    }
    write_removal(DeviceRemoved { identity: identity_base(&input.identity), device_hash: input.device_hash, at: input.at, signer: input.signer, signature: input.signature })
}

fn write_removal(entry: DeviceRemoved) -> ExternResult<ActionHash> {
    if let Some(hash) = already(get_removals(entry.identity.clone())?, &entry) {
        return Ok(hash);
    }
    let hash = create_entry(&EntryZomes::IntegrityDevices(EntryTypes::DeviceRemoved(entry.clone())))?;
    create_link(entry.identity.clone(), hash.clone(), LinkTypes::IdentityToRemovals, ())?;
    let index = removed_device_base(&entry.identity, &entry.device_hash).ok_or(wasm_error!("device_hash must be 32 bytes"))?;
    create_link(index, hash.clone(), LinkTypes::RemovedDeviceIndex, ())?;
    Ok(hash)
}

/// Every EnrollmentKey record of an identity.
#[hdk_extern]
pub fn get_enrollment_keys(identity: AgentPubKey) -> ExternResult<Vec<Record>> {
    let identity = identity_base(&identity);
    let mut out = Vec::new();
    for record in records_linked_from(&identity, LinkTypes::IdentityToEnrollmentKeys)? {
        if enrollment_key_of(&record, &identity)?.is_some() {
            out.push(record);
        }
    }
    Ok(out)
}

/// Every EnrollmentCancelled record of an identity.
#[hdk_extern]
pub fn get_enrollment_cancellations(identity: AgentPubKey) -> ExternResult<Vec<Record>> {
    let identity = identity_base(&identity);
    let mut out = Vec::new();
    for record in records_linked_from(&identity, LinkTypes::IdentityToCancellations)? {
        let Some(c) = typed::<EnrollmentCancelled>(&record, UnitEntryTypes::EnrollmentCancelled)? else { continue };
        if c.identity == identity && verifies(c.identity.get_raw_32(), &c.identity_signature, &enrollment_cancel_statement(&c.identity, &c.enrollment_key, c.at))? {
            out.push(record);
        }
    }
    Ok(out)
}

/// Every DeviceRemoved record of an identity.
#[hdk_extern]
pub fn get_removals(identity: AgentPubKey) -> ExternResult<Vec<Record>> {
    let identity = identity_base(&identity);
    let mut out = Vec::new();
    for record in records_linked_from(&identity, LinkTypes::IdentityToRemovals)? {
        if typed::<DeviceRemoved>(&record, UnitEntryTypes::DeviceRemoved)?.is_some_and(|r| r.identity == identity) {
            out.push(record);
        }
    }
    Ok(out)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RemovalForDeviceInput {
    pub identity: AgentPubKey,
    /// The device key's 32 bytes, as the verifier was shown it.
    pub device_key: Vec<u8>,
}

/// The identity's removal of a device, if it removed it. A removal another
/// identity wrote of the same device key is not this identity's, and is
/// not found here.
#[hdk_extern]
pub fn get_removal_for_device(input: RemovalForDeviceInput) -> ExternResult<Option<Record>> {
    if input.device_key.len() != 32 {
        return Err(wasm_error!("device_key must be 32 bytes"));
    }
    let identity = identity_base(&input.identity);
    let device_hash = device_hash_of(&input.device_key);
    let base = removed_device_base(&identity, &device_hash).ok_or(wasm_error!("device_key must be 32 bytes"))?;
    let links = get_links(LinkQuery::try_new(base, LinkTypes::RemovedDeviceIndex)?, GetStrategy::default())?;
    for link in links {
        if let Some(hash) = record_hash_from(link) {
            if let Some(record) = get(hash, GetOptions::default())? {
                if typed::<DeviceRemoved>(&record, UnitEntryTypes::DeviceRemoved)?.is_some_and(|r| r.identity == identity && r.device_hash == device_hash) {
                    return Ok(Some(record));
                }
            }
        }
    }
    Ok(None)
}

/// The enrollment key in force for an identity at `at` (the readers' rule).
#[hdk_extern]
pub fn enrollment_key_in_force(input: InForceInput) -> ExternResult<Option<EnrollmentKeyInForce>> {
    let keys = get_enrollment_keys(input.identity.clone())?;
    let cancellations = get_enrollment_cancellations(input.identity)?;
    let mut cancelled: Vec<ActionHash> = Vec::new();
    for record in &cancellations {
        if let Some(c) = typed::<EnrollmentCancelled>(record, UnitEntryTypes::EnrollmentCancelled)? {
            cancelled.push(c.enrollment_record);
        }
    }
    let mut best: Option<EnrollmentKeyInForce> = None;
    for record in keys {
        let hash = record.action_address().clone();
        if cancelled.contains(&hash) {
            continue;
        }
        let Some(key) = typed::<EnrollmentKey>(&record, UnitEntryTypes::EnrollmentKey)? else { continue };
        if key.effective_at > input.at {
            continue;
        }
        if best.as_ref().map_or(true, |b| key.effective_at > b.effective_at) {
            best = Some(EnrollmentKeyInForce { record: hash, enrollment_key: key.enrollment_key, effective_at: key.effective_at });
        }
    }
    Ok(best)
}
