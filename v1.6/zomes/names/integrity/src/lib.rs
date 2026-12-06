//! Flowsta Identity DNA v1.6 - names integrity zome.
//!
//! Public records that say which identity holds which username, so a
//! person can be found by their name from the network and a name does not
//! depend on any one service lasting.
//!
//! A username is unique because one registry grants it. What the registry
//! hands out is a statement signed with a key used for nothing else, the
//! names key. A person who chose to be found by their name has that
//! statement here. Three records:
//!
//!   - `NameGranted`: identity I holds the name whose hash is H since
//!     `granted_at`; signed by a names key.
//!   - `NameReleased`: I no longer holds H since `released_at`; signed by a
//!     names key, or by I (a person may always give a name up).
//!   - `NamesKeyEnded`: K is no longer a names key; signed by the root key.
//!
//! Which key is a names key is a statement too, signed by the root key:
//! "K is a names key from `from`". A grant, and a release a names key
//! signed, carries that statement inside it, so a record is checked from
//! the root key down with nothing fetched.
//!
//! The root key is fixed in this network's properties (`names_root`), so
//! the network's own identity commits to it. It signs names keys and
//! nothing else, and is kept offline. A names key is the one a registry
//! uses day to day; if it is ever lost or stolen the root key ends it with
//! one record that every reader sees, and names a new one, with no new
//! network and no update of anyone's app.
//!
//! Every record proves itself: the statements inside it are signed, and
//! the rules below check the signatures and nothing about who wrote the
//! record to the network. So anyone may write one. A person's own app can
//! put their grant back if every node lost it; a copy of a true record
//! says the same true thing; and a record made up by anyone else is
//! refused by every peer.
//!
//! Statements (keys as standard base64 of the 32 bytes, hashes as hex,
//! times in Unix milliseconds):
//!   flowsta-name-granted:v1:<I>:<H>:<granted_at>     signed by a names key
//!   flowsta-name-released:v1:<I>:<H>:<released_at>   signed by a names key, or by I
//!   flowsta-names-key:v1:<K>:<from>                  signed by the root key
//!   flowsta-names-key-ended:v1:<K>:<at>              signed by the root key
//! H is SHA-256 of the name in lowercase. These are the statements the
//! public `flowsta-names` crate checks.
//!
//! What the rules hold to, beyond the signatures:
//!   - A record is checked wherever it is stored: as an entry, and as the
//!     record itself, so "a valid record" always means these rules ran.
//!   - A record fetched by a rule is read as the kind it was written as,
//!     never as another kind that happens to decode.
//!   - No record is updated or deleted, and no link is removed.
//!   - A link carries its record's signature as its tag, so a reader can
//!     tell copies apart and choose what to fetch before fetching it.
//!
//! What needs a lookup (was the names key ended; was the grant released;
//! which grant is the latest) is the readers' rule, in the coordinator's
//! `resolve_name`.
use base64::Engine;
use hdi::prelude::*;
use sha2::{Digest, Sha256};

pub const GRANTED_PREFIX: &str = "flowsta-name-granted:v1:";
pub const RELEASED_PREFIX: &str = "flowsta-name-released:v1:";
pub const KEY_PREFIX: &str = "flowsta-names-key:v1:";
pub const KEY_ENDED_PREFIX: &str = "flowsta-names-key-ended:v1:";
/// A name is this long at most.
pub const NAME_MAX: usize = 30;
/// How far a time inside a statement may be ahead of the time its record
/// was written (clocks differ). A statement dated further ahead is refused.
pub const AHEAD_MS: i64 = 10 * 60 * 1000;

/// This network's properties.
#[derive(Serialize, Deserialize, Debug, SerializedBytes)]
pub struct Properties {
    /// The root key's 32 bytes in standard base64.
    pub names_root: String,
}

// ── Entry types ─────────────────────────────────────────────────────

/// "K is a names key from `from`", signed by the root key. Carried inside
/// the records a names key signs.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct NamesKey {
    /// The names key's public half (32 bytes).
    pub key: Vec<u8>,
    /// Unix ms: what this key signs is dated from here on.
    pub from: i64,
    /// The root key's signature over the names-key statement (64 bytes).
    pub root_signature: Vec<u8>,
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NamesKeyEnded {
    pub key: Vec<u8>,
    /// Unix ms.
    pub at: i64,
    /// The root key's signature over the names-key-ended statement.
    pub root_signature: Vec<u8>,
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NameGranted {
    /// The identity (its network key; the DID's key).
    pub identity: AgentPubKey,
    /// SHA-256 of the name in lowercase (32 bytes).
    pub name_hash: Vec<u8>,
    /// Unix ms; the time inside the statement.
    pub granted_at: i64,
    /// The names key that signed, as the root key named it.
    pub names_key: NamesKey,
    /// That key's signature over the granted statement (64 bytes).
    pub signature: Vec<u8>,
    /// The name itself, when the person publishes it so their identity can
    /// be shown by name. Must hash to `name_hash`.
    pub name: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub enum ReleaseSigner {
    /// Signed by this names key, as the root key named it.
    NamesKey(NamesKey),
    /// Signed by the identity itself.
    Identity,
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NameReleased {
    pub identity: AgentPubKey,
    pub name_hash: Vec<u8>,
    /// Unix ms.
    pub released_at: i64,
    pub signer: ReleaseSigner,
    /// The signer's signature over the released statement.
    pub signature: Vec<u8>,
}

#[hdk_entry_types]
#[unit_enum(UnitEntryTypes)]
#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum EntryTypes {
    NamesKeyEnded(NamesKeyEnded),
    NameGranted(NameGranted),
    NameReleased(NameReleased),
}

#[derive(Serialize, Deserialize)]
#[hdk_link_types]
pub enum LinkTypes {
    /// name hash (as an ExternalHash) -> NameGranted record; tag: the
    /// grant's signature
    NameToGrants,
    /// name hash -> NameReleased record; tag: the identity's 32 bytes,
    /// then the release's signature
    NameToReleases,
    /// identity key -> NameGranted record; tag: the grant's signature
    IdentityToGrants,
    /// identity key -> NameReleased record; tag: as NameToReleases
    IdentityToReleases,
    /// names key (as an ExternalHash) -> NamesKeyEnded record; tag: the
    /// root key's signature
    EndedKeyIndex,
}

// ── Statements ──────────────────────────────────────────────────────

/// Standard base64 of a key's 32 bytes, as statements spell keys.
pub fn key32(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// True for a name as a statement holds it: 1 to 30 characters, a lowercase
/// letter first, then lowercase letters, digits, `-` or `_`.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_lowercase())
        && name.len() <= NAME_MAX
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub fn name_hash_of(name: &str) -> Vec<u8> {
    Sha256::digest(name.as_bytes()).to_vec()
}

pub fn granted_statement(identity: &AgentPubKey, name_hash: &[u8], granted_at: i64) -> String {
    format!("{GRANTED_PREFIX}{}:{}:{}", key32(identity.get_raw_32()), hex(name_hash), granted_at)
}

pub fn released_statement(identity: &AgentPubKey, name_hash: &[u8], released_at: i64) -> String {
    format!("{RELEASED_PREFIX}{}:{}:{}", key32(identity.get_raw_32()), hex(name_hash), released_at)
}

pub fn names_key_statement(key: &[u8], from: i64) -> String {
    format!("{KEY_PREFIX}{}:{}", key32(key), from)
}

pub fn names_key_ended_statement(key: &[u8], at: i64) -> String {
    format!("{KEY_ENDED_PREFIX}{}:{}", key32(key), at)
}

/// The link base for 32 bytes that are not a record of this network: a
/// name's hash, or a names key. `None` unless there are exactly 32.
pub fn base_of(bytes_32: &[u8]) -> Option<ExternalHash> {
    if bytes_32.len() != 32 {
        return None;
    }
    let mut bytes = Vec::with_capacity(36);
    bytes.extend_from_slice(&[0x84, 0x24, 0x24]);
    bytes.extend_from_slice(bytes_32);
    bytes.push(0x00);
    Some(ExternalHash::from_raw_36(bytes))
}

/// The tag a release's links carry: whose release, then its signature.
pub fn release_tag(release: &NameReleased) -> Vec<u8> {
    let mut tag = release.identity.get_raw_32().to_vec();
    tag.extend_from_slice(&release.signature);
    tag
}

/// The root key in this network's properties.
pub fn names_root() -> ExternResult<Vec<u8>> {
    let properties = Properties::try_from(dna_info()?.modifiers.properties)
        .map_err(|_| wasm_error!("this network's properties name no names_root"))?;
    let root = base64::engine::general_purpose::STANDARD
        .decode(properties.names_root.trim())
        .map_err(|_| wasm_error!("names_root is not base64"))?;
    if root.len() != 32 {
        return Err(wasm_error!("names_root is not 32 bytes"));
    }
    Ok(root)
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

// ── Validation ──────────────────────────────────────────────────────

#[cfg_attr(not(feature = "integrity"), hdk_extern)]
pub fn validate(op: Op) -> ExternResult<ValidateCallbackResult> {
    match op.flattened::<EntryTypes, LinkTypes>()? {
        // The same rules where the entry is stored and where the record is.
        FlatOp::CreateEntry(OpEntry::CreateEntry { app_entry, action }) => validate_entry(&app_entry, action.header.timestamp),
        FlatOp::CreateRecord(OpRecord::CreateEntry { app_entry, action }) => validate_entry(&app_entry, action.header.timestamp),
        FlatOp::Link(OpLink::CreateLink { link_type, action }) => validate_link(link_type, &action.data.base_address, &action.data.target_address, &action.data.tag),
        FlatOp::CreateRecord(OpRecord::CreateLink { link_type, action }) => validate_link(link_type, &action.data.base_address, &action.data.target_address, &action.data.tag),

        // None of these records is ever updated; a change is a new record.
        FlatOp::CreateEntry(OpEntry::UpdateEntry { .. })
        | FlatOp::Update(OpUpdate::Entry { .. })
        | FlatOp::Update(OpUpdate::PrivateEntry { .. })
        | FlatOp::CreateRecord(OpRecord::UpdateEntry { .. })
        | FlatOp::CreateRecord(OpRecord::UpdatePrivateEntry { .. }) => invalid("name records cannot be updated"),
        // These records are public.
        FlatOp::CreateRecord(OpRecord::CreatePrivateEntry { .. }) => invalid("name records are public"),

        // A grant, a release and a key's ending are permanent. A delete of
        // something that is not this zome's (a capability grant) is not
        // ours to refuse.
        FlatOp::Delete(OpDelete { action }) => validate_delete(&action.data.deletes_address),
        FlatOp::CreateRecord(OpRecord::DeleteEntry { action }) => validate_delete(&action.data.deletes_address),
        FlatOp::Link(OpLink::DeleteLink { .. }) => invalid("name record links cannot be removed"),
        FlatOp::CreateRecord(OpRecord::DeleteLink { action }) => match &must_get_action(action.data.link_add_address.clone())?.action().data {
            ActionData::CreateLink(link) if link.zome_index == zome_info()?.id => invalid("name record links cannot be removed"),
            _ => Ok(ValidateCallbackResult::Valid),
        },
        _ => Ok(ValidateCallbackResult::Valid),
    }
}

fn invalid(reason: &str) -> ExternResult<ValidateCallbackResult> {
    Ok(ValidateCallbackResult::Invalid(reason.to_string()))
}

fn validate_entry(entry: &EntryTypes, written: Timestamp) -> ExternResult<ValidateCallbackResult> {
    let written_ms = written.as_millis();
    match entry {
        EntryTypes::NamesKeyEnded(e) => validate_names_key_ended(e, written_ms),
        EntryTypes::NameGranted(e) => validate_name_granted(e, written_ms),
        EntryTypes::NameReleased(e) => validate_name_released(e, written_ms),
    }
}

fn validate_delete(deleted: &ActionHash) -> ExternResult<ValidateCallbackResult> {
    match &must_get_action(deleted.clone())?.action().data {
        ActionData::Create(CreateData { entry_type: EntryType::App(def), .. }) | ActionData::Update(UpdateData { entry_type: EntryType::App(def), .. }) if def.zome_index == zome_info()?.id => invalid("name records cannot be deleted"),
        _ => Ok(ValidateCallbackResult::Valid),
    }
}

/// A link starts from what the record it points at names, points at the
/// kind of record it is for, and carries that record's signature as its
/// tag.
fn validate_link(link_type: LinkTypes, base: &AnyLinkableHash, target: &AnyLinkableHash, tag: &LinkTag) -> ExternResult<ValidateCallbackResult> {
    let target = match ActionHash::try_from(target.clone()) {
        Ok(h) => h,
        Err(_) => return invalid("a name link must point at a record"),
    };
    let record = must_get_valid_record(target)?;
    let expected: Option<(Option<AnyLinkableHash>, Vec<u8>)> = match link_type {
        LinkTypes::NameToGrants => typed::<NameGranted>(&record, UnitEntryTypes::NameGranted)?.map(|g| (base_of(&g.name_hash).map(Into::into), g.signature)),
        LinkTypes::IdentityToGrants => typed::<NameGranted>(&record, UnitEntryTypes::NameGranted)?.map(|g| (Some(g.identity.into()), g.signature)),
        LinkTypes::NameToReleases => typed::<NameReleased>(&record, UnitEntryTypes::NameReleased)?.map(|r| (base_of(&r.name_hash).map(Into::into), release_tag(&r))),
        LinkTypes::IdentityToReleases => typed::<NameReleased>(&record, UnitEntryTypes::NameReleased)?.map(|r| (Some(r.identity.clone().into()), release_tag(&r))),
        LinkTypes::EndedKeyIndex => typed::<NamesKeyEnded>(&record, UnitEntryTypes::NamesKeyEnded)?.map(|k| (base_of(&k.key).map(Into::into), k.root_signature)),
    };
    match expected {
        None => invalid("a name link must point at the kind of record it is for"),
        Some((Some(expected_base), expected_tag)) if &expected_base == base => {
            if tag.0 == expected_tag {
                Ok(ValidateCallbackResult::Valid)
            } else {
                invalid("a name link must carry its record's signature as its tag")
            }
        }
        Some(_) => invalid("a name link must start from what its record names"),
    }
}

/// Holds when the root key signed that this is a names key from `from`.
fn names_key_holds(key: &NamesKey) -> ExternResult<Result<(), &'static str>> {
    if key.key.len() != 32 {
        return Ok(Err("a names key must be 32 bytes"));
    }
    if key.from <= 0 {
        return Ok(Err("from must be a positive timestamp"));
    }
    if !verifies(&names_root()?, &key.root_signature, &names_key_statement(&key.key, key.from))? {
        return Ok(Err("the names key is not signed by the root key"));
    }
    Ok(Ok(()))
}

/// Valid when: the root key signed that this names key is ended, at a time
/// not after the record was written.
fn validate_names_key_ended(e: &NamesKeyEnded, written_ms: i64) -> ExternResult<ValidateCallbackResult> {
    if e.key.len() != 32 { return invalid("a names key must be 32 bytes"); }
    if e.at <= 0 { return invalid("at must be a positive timestamp"); }
    if e.at > written_ms.saturating_add(AHEAD_MS) { return invalid("a names key cannot be ended at a time still to come"); }
    if !verifies(&names_root()?, &e.root_signature, &names_key_ended_statement(&e.key, e.at))? {
        return invalid("the end of the names key is not signed by the root key");
    }
    Ok(ValidateCallbackResult::Valid)
}

/// Valid when: the names key inside it is one the root key named; that key
/// signed the grant, dated from the key's start and not after the record
/// was written; and a name that is spelled out is in the form of a name
/// and hashes to `name_hash`.
fn validate_name_granted(e: &NameGranted, written_ms: i64) -> ExternResult<ValidateCallbackResult> {
    if e.name_hash.len() != 32 { return invalid("name_hash must be 32 bytes"); }
    if e.granted_at <= 0 { return invalid("granted_at must be a positive timestamp"); }
    if e.granted_at > written_ms.saturating_add(AHEAD_MS) { return invalid("a grant cannot be dated at a time still to come"); }
    if let Some(name) = &e.name {
        if !valid_name(name) { return invalid("the name is not in the form of a name"); }
        if name_hash_of(name) != e.name_hash { return invalid("the name does not hash to name_hash"); }
    }
    if let Err(why) = names_key_holds(&e.names_key)? { return invalid(why); }
    if e.granted_at < e.names_key.from { return invalid("the grant is dated before its names key began"); }
    if !verifies(&e.names_key.key, &e.signature, &granted_statement(&e.identity, &e.name_hash, e.granted_at))? {
        return invalid("the grant is not signed by the names key");
    }
    Ok(ValidateCallbackResult::Valid)
}

/// Valid when: signed by the identity, or by a names key the root key
/// named (dated from that key's start); not after the record was written.
fn validate_name_released(e: &NameReleased, written_ms: i64) -> ExternResult<ValidateCallbackResult> {
    if e.name_hash.len() != 32 { return invalid("name_hash must be 32 bytes"); }
    if e.released_at <= 0 { return invalid("released_at must be a positive timestamp"); }
    if e.released_at > written_ms.saturating_add(AHEAD_MS) { return invalid("a release cannot be dated at a time still to come"); }
    let statement = released_statement(&e.identity, &e.name_hash, e.released_at);
    match &e.signer {
        ReleaseSigner::Identity => {
            if !verifies(e.identity.get_raw_32(), &e.signature, &statement)? {
                return invalid("the release is not signed by the identity");
            }
        }
        ReleaseSigner::NamesKey(key) => {
            if let Err(why) = names_key_holds(key)? { return invalid(why); }
            if e.released_at < key.from { return invalid("the release is dated before its names key began"); }
            if !verifies(&key.key, &e.signature, &statement)? {
                return invalid("the release is not signed by the names key");
            }
        }
    }
    Ok(ValidateCallbackResult::Valid)
}
