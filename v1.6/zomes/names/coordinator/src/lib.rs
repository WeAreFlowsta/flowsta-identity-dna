//! Flowsta Identity DNA v1.6 - names coordinator zome.
//!
//! Writes the name records (every statement is signed elsewhere: by the
//! registry's names key, the root key, or the identity; the conductor's own
//! key only authors) and answers the lookups: the statements filed under a
//! name or an identity, and `resolve_name`, the readers' rule.
use hdk::prelude::*;
use names_integrity::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    IntegrityNames(names_integrity::EntryTypes),
}

#[derive(Serialize, Deserialize, Debug)]
pub struct NamesKeyInput {
    pub key: Vec<u8>,
    pub from: i64,
    pub root_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct NamesKeyEndedInput {
    pub key: Vec<u8>,
    pub at: i64,
    pub root_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct GrantInput {
    pub identity: AgentPubKey,
    pub name_hash: Vec<u8>,
    pub granted_at: i64,
    /// The names key that signed (32 bytes); its record is found here.
    pub names_key: Vec<u8>,
    pub signature: Vec<u8>,
    /// The name itself, when the person publishes it.
    pub name: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ReleaseInput {
    pub identity: AgentPubKey,
    pub name_hash: Vec<u8>,
    pub released_at: i64,
    /// The names key that signed, or `None` when the identity signed.
    pub names_key: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

/// Where a name stands, by the readers' rule.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct NameStanding {
    /// The grant that holds the name now.
    pub holder: Option<Record>,
    /// More than one identity holds a grant of the name that was not
    /// released. A registry never signs that: a reader that sees it has
    /// found a names key misused, or a release that has not reached it yet.
    pub contested: bool,
}

/// Where an identity's links start: its key re-derived for this DNA's
/// location bytes, so a key from any context finds the same base.
fn identity_base(identity: &AgentPubKey) -> AgentPubKey {
    AgentPubKey::from_raw_32(identity.get_raw_32().to_vec())
}

fn check_32(bytes: &[u8], what: &str) -> ExternResult<()> {
    if bytes.len() == 32 {
        Ok(())
    } else {
        Err(wasm_error!(format!("{what} must be 32 bytes")))
    }
}

fn records_linked_from(base: impl Into<AnyLinkableHash>, link_type: LinkTypes) -> ExternResult<Vec<Record>> {
    let links = get_links(LinkQuery::try_new(base.into(), link_type)?, GetStrategy::default())?;
    let mut seen: Vec<ActionHash> = Vec::new();
    let mut out = Vec::new();
    for link in links {
        let Ok(hash) = ActionHash::try_from(link.target) else { continue };
        if seen.contains(&hash) {
            continue;
        }
        seen.push(hash.clone());
        if let Some(record) = get(hash, GetOptions::default())? {
            out.push(record);
        }
    }
    Ok(out)
}

/// The record of a names key, if the root key named it.
#[hdk_extern]
pub fn get_names_key(key: Vec<u8>) -> ExternResult<Option<Record>> {
    check_32(&key, "a names key")?;
    Ok(records_linked_from(base_of(&key), LinkTypes::NamesKeyIndex)?.into_iter().next())
}

/// The record that ended a names key, if the root key ended it.
#[hdk_extern]
pub fn get_names_key_ended(key: Vec<u8>) -> ExternResult<Option<Record>> {
    check_32(&key, "a names key")?;
    Ok(records_linked_from(base_of(&key), LinkTypes::EndedKeyIndex)?.into_iter().next())
}

/// Writes the root key's statement that `key` is a names key. Written once:
/// a second call for the same key answers with the record already there.
#[hdk_extern]
pub fn publish_names_key(input: NamesKeyInput) -> ExternResult<ActionHash> {
    check_32(&input.key, "a names key")?;
    if let Some(record) = get_names_key(input.key.clone())? {
        return Ok(record.action_address().clone());
    }
    let entry = NamesKey { key: input.key, from: input.from, root_signature: input.root_signature };
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NamesKey(entry.clone())))?;
    create_link(base_of(&entry.key), hash.clone(), LinkTypes::NamesKeyIndex, ())?;
    Ok(hash)
}

/// Writes the root key's statement that a names key is ended.
#[hdk_extern]
pub fn end_names_key(input: NamesKeyEndedInput) -> ExternResult<ActionHash> {
    check_32(&input.key, "a names key")?;
    let entry = NamesKeyEnded { key: input.key, at: input.at, root_signature: input.root_signature };
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NamesKeyEnded(entry.clone())))?;
    create_link(base_of(&entry.key), hash.clone(), LinkTypes::EndedKeyIndex, ())?;
    Ok(hash)
}

fn key_record_of(names_key: &[u8]) -> ExternResult<ActionHash> {
    check_32(names_key, "a names key")?;
    get_names_key(names_key.to_vec())?
        .map(|record| record.action_address().clone())
        .ok_or(wasm_error!("this network has no record of that names key"))
}

/// Writes a grant, filed under the name's hash and under the identity.
/// The same grant written again answers with the record already there.
#[hdk_extern]
pub fn publish_grant(input: GrantInput) -> ExternResult<ActionHash> {
    check_32(&input.name_hash, "name_hash")?;
    let entry = NameGranted {
        identity: identity_base(&input.identity),
        name_hash: input.name_hash,
        granted_at: input.granted_at,
        key_record: key_record_of(&input.names_key)?,
        signature: input.signature,
        name: input.name,
    };
    for record in records_linked_from(base_of(&entry.name_hash), LinkTypes::NameToGrants)? {
        if record.entry().to_app_option::<NameGranted>().ok().flatten().as_ref() == Some(&entry) {
            return Ok(record.action_address().clone());
        }
    }
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameGranted(entry.clone())))?;
    create_link(base_of(&entry.name_hash), hash.clone(), LinkTypes::NameToGrants, ())?;
    create_link(entry.identity.clone(), hash.clone(), LinkTypes::IdentityToGrants, ())?;
    Ok(hash)
}

/// Writes a release, filed under the name's hash and under the identity.
#[hdk_extern]
pub fn publish_release(input: ReleaseInput) -> ExternResult<ActionHash> {
    check_32(&input.name_hash, "name_hash")?;
    let signer = match &input.names_key {
        Some(key) => ReleaseSigner::NamesKey { key_record: key_record_of(key)? },
        None => ReleaseSigner::Identity,
    };
    let entry = NameReleased {
        identity: identity_base(&input.identity),
        name_hash: input.name_hash,
        released_at: input.released_at,
        signer,
        signature: input.signature,
    };
    for record in records_linked_from(base_of(&entry.name_hash), LinkTypes::NameToReleases)? {
        if record.entry().to_app_option::<NameReleased>().ok().flatten().as_ref() == Some(&entry) {
            return Ok(record.action_address().clone());
        }
    }
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameReleased(entry.clone())))?;
    create_link(base_of(&entry.name_hash), hash.clone(), LinkTypes::NameToReleases, ())?;
    create_link(entry.identity.clone(), hash.clone(), LinkTypes::IdentityToReleases, ())?;
    Ok(hash)
}

/// Every grant filed under a name's hash.
#[hdk_extern]
pub fn get_grants_for_name(name_hash: Vec<u8>) -> ExternResult<Vec<Record>> {
    check_32(&name_hash, "name_hash")?;
    records_linked_from(base_of(&name_hash), LinkTypes::NameToGrants)
}

/// Every release filed under a name's hash.
#[hdk_extern]
pub fn get_releases_for_name(name_hash: Vec<u8>) -> ExternResult<Vec<Record>> {
    check_32(&name_hash, "name_hash")?;
    records_linked_from(base_of(&name_hash), LinkTypes::NameToReleases)
}

/// Every grant filed under an identity.
#[hdk_extern]
pub fn get_grants_for_identity(identity: AgentPubKey) -> ExternResult<Vec<Record>> {
    records_linked_from(identity_base(&identity), LinkTypes::IdentityToGrants)
}

/// Every release filed under an identity.
#[hdk_extern]
pub fn get_releases_for_identity(identity: AgentPubKey) -> ExternResult<Vec<Record>> {
    records_linked_from(identity_base(&identity), LinkTypes::IdentityToReleases)
}

/// Whether the key behind a `NamesKey` record was ended. A statement by an
/// ended key counts for nothing, whatever date it carries: a stolen key
/// signs any date. The registry signs what it holds again with its new key.
fn ended(key_record: &ActionHash, known: &mut Vec<(ActionHash, bool)>) -> ExternResult<bool> {
    if let Some((_, was)) = known.iter().find(|(hash, _)| hash == key_record) {
        return Ok(*was);
    }
    let was = match get(key_record.clone(), GetOptions::default())?.and_then(|r| r.entry().to_app_option::<NamesKey>().ok().flatten()) {
        Some(key) => get_names_key_ended(key.key)?.is_some(),
        // A grant is only valid with its key record, so this is a record
        // that has not reached this reader: not counted until it has.
        None => true,
    };
    known.push((key_record.clone(), was));
    Ok(was)
}

/// The readers' rule for a name: of the grants filed under its hash, leave
/// out those whose names key was ended and those released (a release of
/// the same name and identity at or after the grant, itself by the identity
/// or by a names key that was not ended); the latest of what is left holds
/// the name.
#[hdk_extern]
pub fn resolve_name(name_hash: Vec<u8>) -> ExternResult<NameStanding> {
    let mut known = Vec::new();
    let mut releases: Vec<NameReleased> = Vec::new();
    for record in get_releases_for_name(name_hash.clone())? {
        let Some(release) = record.entry().to_app_option::<NameReleased>().ok().flatten() else { continue };
        let counts = match &release.signer {
            ReleaseSigner::Identity => true,
            ReleaseSigner::NamesKey { key_record } => !ended(key_record, &mut known)?,
        };
        if counts {
            releases.push(release);
        }
    }
    let mut live: Vec<(NameGranted, Record)> = Vec::new();
    for record in get_grants_for_name(name_hash)? {
        let Some(grant) = record.entry().to_app_option::<NameGranted>().ok().flatten() else { continue };
        if ended(&grant.key_record, &mut known)? {
            continue;
        }
        if releases.iter().any(|r| r.identity == grant.identity && r.released_at >= grant.granted_at) {
            continue;
        }
        live.push((grant, record));
    }
    live.sort_by(|(a, _), (b, _)| b.granted_at.cmp(&a.granted_at).then(a.identity.get_raw_32().cmp(b.identity.get_raw_32())));
    let contested = live.iter().any(|(grant, _)| grant.identity != live[0].0.identity);
    Ok(NameStanding { holder: live.into_iter().next().map(|(_, record)| record), contested })
}
