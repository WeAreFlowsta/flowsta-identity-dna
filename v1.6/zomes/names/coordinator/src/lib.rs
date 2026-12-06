//! Flowsta Identity DNA v1.6 - names coordinator zome.
//!
//! Writes the name records (every statement is signed elsewhere: by a
//! names key, the root key, or the identity; the conductor's own key only
//! authors) and answers the lookups: the statements filed under a name or
//! an identity, and `resolve_name`, the readers' rule.
//!
//! A reader here trusts nothing it fetched: each record is read as the
//! kind it was written as, and its signatures are checked again, from the
//! root key down. It chooses what to fetch from the tags on the links, so
//! records nobody needs cost it nothing.
use hdk::prelude::*;
use names_integrity::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    IntegrityNames(names_integrity::EntryTypes),
}

/// The most records one lookup fetches of one kind: more than any honest
/// name or identity has.
const FETCH_MAX: usize = 64;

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
    /// The names key that signed, as the root key named it.
    pub names_key: NamesKey,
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
    pub names_key: Option<NamesKey>,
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

fn base(bytes: &[u8], what: &str) -> ExternResult<ExternalHash> {
    base_of(bytes).ok_or(wasm_error!(format!("{what} must be 32 bytes")))
}

/// The links of one kind from a base, one per tag (a copy of a record
/// carries the same tag), those `wanted` only, the latest `FETCH_MAX`.
fn links_by_tag(base: impl Into<AnyLinkableHash>, link_type: LinkTypes, wanted: impl Fn(&[u8]) -> bool) -> ExternResult<Vec<Link>> {
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut out = Vec::new();
    for link in get_links(LinkQuery::try_new(base.into(), link_type)?, GetStrategy::default())?.into_iter().rev() {
        if out.len() >= FETCH_MAX {
            break;
        }
        if !wanted(&link.tag.0) || seen.contains(&link.tag.0) {
            continue;
        }
        seen.push(link.tag.0.clone());
        out.push(link);
    }
    Ok(out)
}

fn fetch<T>(links: Vec<Link>, kind: UnitEntryTypes) -> ExternResult<Vec<(T, Record)>>
where
    T: TryFrom<SerializedBytes, Error = SerializedBytesError>,
{
    let mut out = Vec::new();
    for link in links {
        let Ok(hash) = ActionHash::try_from(link.target) else { continue };
        let Some(record) = get(hash, GetOptions::default())? else { continue };
        if let Some(entry) = typed::<T>(&record, kind)? {
            out.push((entry, record));
        }
    }
    Ok(out)
}

/// The root key named this names key.
fn named(key: &NamesKey, root: &[u8]) -> ExternResult<bool> {
    Ok(key.key.len() == 32 && verifies(root, &key.root_signature, &names_key_statement(&key.key, key.from))?)
}

/// A grant that holds by itself: from the root key down.
fn grant_holds(grant: &NameGranted, root: &[u8]) -> ExternResult<bool> {
    Ok(named(&grant.names_key, root)?
        && grant.granted_at >= grant.names_key.from
        && verifies(&grant.names_key.key, &grant.signature, &granted_statement(&grant.identity, &grant.name_hash, grant.granted_at))?)
}

/// A release that holds by itself, with the names key that signed it when
/// one did.
fn release_holds(release: &NameReleased, root: &[u8]) -> ExternResult<bool> {
    let statement = released_statement(&release.identity, &release.name_hash, release.released_at);
    match &release.signer {
        ReleaseSigner::Identity => verifies(release.identity.get_raw_32(), &release.signature, &statement),
        ReleaseSigner::NamesKey(key) => Ok(named(key, root)? && release.released_at >= key.from && verifies(&key.key, &release.signature, &statement)?),
    }
}

/// Whether the root key ended this names key. A statement by an ended key
/// counts for nothing, whatever date it carries: a stolen key signs any
/// date. The registry signs what it holds again with its new key.
fn ended(key: &[u8], root: &[u8], known: &mut Vec<(Vec<u8>, bool)>) -> ExternResult<bool> {
    if let Some((_, was)) = known.iter().find(|(k, _)| k == key) {
        return Ok(*was);
    }
    let mut was = false;
    for (record, _) in fetch::<NamesKeyEnded>(links_by_tag(base(key, "a names key")?, LinkTypes::EndedKeyIndex, |_| true)?, UnitEntryTypes::NamesKeyEnded)? {
        if record.key == key && verifies(root, &record.root_signature, &names_key_ended_statement(&record.key, record.at))? {
            was = true;
            break;
        }
    }
    known.push((key.to_vec(), was));
    Ok(was)
}

/// The record that ended a names key, if the root key ended it.
#[hdk_extern]
pub fn get_names_key_ended(key: Vec<u8>) -> ExternResult<Option<Record>> {
    let root = names_root()?;
    for (ended, record) in fetch::<NamesKeyEnded>(links_by_tag(base(&key, "a names key")?, LinkTypes::EndedKeyIndex, |_| true)?, UnitEntryTypes::NamesKeyEnded)? {
        if ended.key == key && verifies(&root, &ended.root_signature, &names_key_ended_statement(&ended.key, ended.at))? {
            return Ok(Some(record));
        }
    }
    Ok(None)
}

/// Writes the root key's statement that a names key is ended. Written
/// once: the same statement again answers with the record already there.
#[hdk_extern]
pub fn end_names_key(input: NamesKeyEndedInput) -> ExternResult<ActionHash> {
    let key_base = base(&input.key, "a names key")?;
    let entry = NamesKeyEnded { key: input.key, at: input.at, root_signature: input.root_signature };
    if let Some(link) = links_by_tag(key_base.clone(), LinkTypes::EndedKeyIndex, |tag| tag == entry.root_signature.as_slice())?.into_iter().next() {
        if let Ok(hash) = ActionHash::try_from(link.target) {
            return Ok(hash);
        }
    }
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NamesKeyEnded(entry.clone())))?;
    create_link(key_base, hash.clone(), LinkTypes::EndedKeyIndex, entry.root_signature)?;
    Ok(hash)
}

/// Writes a grant, filed under the name's hash and under the identity.
/// The same grant written again answers with the record already there.
#[hdk_extern]
pub fn publish_grant(input: GrantInput) -> ExternResult<ActionHash> {
    let name_base = base(&input.name_hash, "name_hash")?;
    let entry = NameGranted {
        identity: identity_base(&input.identity),
        name_hash: input.name_hash,
        granted_at: input.granted_at,
        names_key: input.names_key,
        signature: input.signature,
        name: input.name,
    };
    for (there, record) in fetch::<NameGranted>(links_by_tag(name_base.clone(), LinkTypes::NameToGrants, |tag| tag == entry.signature.as_slice())?, UnitEntryTypes::NameGranted)? {
        // A copy that spells the name out is as good as this one, or better.
        if there == entry || (entry.name.is_none() && NameGranted { name: None, ..there.clone() } == entry) {
            return Ok(record.action_address().clone());
        }
    }
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameGranted(entry.clone())))?;
    create_link(name_base, hash.clone(), LinkTypes::NameToGrants, entry.signature.clone())?;
    create_link(entry.identity.clone(), hash.clone(), LinkTypes::IdentityToGrants, entry.signature)?;
    Ok(hash)
}

/// Writes a release, filed under the name's hash and under the identity.
/// The same release written again answers with the record already there.
#[hdk_extern]
pub fn publish_release(input: ReleaseInput) -> ExternResult<ActionHash> {
    let name_base = base(&input.name_hash, "name_hash")?;
    let entry = NameReleased {
        identity: identity_base(&input.identity),
        name_hash: input.name_hash,
        released_at: input.released_at,
        signer: match input.names_key {
            Some(key) => ReleaseSigner::NamesKey(key),
            None => ReleaseSigner::Identity,
        },
        signature: input.signature,
    };
    let tag = release_tag(&entry);
    if let Some(link) = links_by_tag(name_base.clone(), LinkTypes::NameToReleases, |t| t == tag.as_slice())?.into_iter().next() {
        if let Ok(hash) = ActionHash::try_from(link.target) {
            return Ok(hash);
        }
    }
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameReleased(entry.clone())))?;
    create_link(name_base, hash.clone(), LinkTypes::NameToReleases, tag.clone())?;
    create_link(entry.identity.clone(), hash.clone(), LinkTypes::IdentityToReleases, tag)?;
    Ok(hash)
}

fn only_holding<T>(found: Vec<(T, Record)>, holds: impl Fn(&T) -> ExternResult<bool>) -> ExternResult<Vec<Record>> {
    let mut out = Vec::new();
    for (entry, record) in found {
        if holds(&entry)? {
            out.push(record);
        }
    }
    Ok(out)
}

/// The grants filed under a name's hash that hold by themselves.
#[hdk_extern]
pub fn get_grants_for_name(name_hash: Vec<u8>) -> ExternResult<Vec<Record>> {
    let root = names_root()?;
    let found = fetch::<NameGranted>(links_by_tag(base(&name_hash, "name_hash")?, LinkTypes::NameToGrants, |_| true)?, UnitEntryTypes::NameGranted)?;
    only_holding(found, |g| Ok(g.name_hash == name_hash && grant_holds(g, &root)?))
}

/// The releases filed under a name's hash that hold by themselves.
#[hdk_extern]
pub fn get_releases_for_name(name_hash: Vec<u8>) -> ExternResult<Vec<Record>> {
    let root = names_root()?;
    let found = fetch::<NameReleased>(links_by_tag(base(&name_hash, "name_hash")?, LinkTypes::NameToReleases, |_| true)?, UnitEntryTypes::NameReleased)?;
    only_holding(found, |r| Ok(r.name_hash == name_hash && release_holds(r, &root)?))
}

/// The grants filed under an identity that hold by themselves.
#[hdk_extern]
pub fn get_grants_for_identity(identity: AgentPubKey) -> ExternResult<Vec<Record>> {
    let (root, identity) = (names_root()?, identity_base(&identity));
    let found = fetch::<NameGranted>(links_by_tag(identity.clone(), LinkTypes::IdentityToGrants, |_| true)?, UnitEntryTypes::NameGranted)?;
    only_holding(found, |g| Ok(g.identity == identity && grant_holds(g, &root)?))
}

/// The releases filed under an identity that hold by themselves.
#[hdk_extern]
pub fn get_releases_for_identity(identity: AgentPubKey) -> ExternResult<Vec<Record>> {
    let (root, identity) = (names_root()?, identity_base(&identity));
    let found = fetch::<NameReleased>(links_by_tag(identity.clone(), LinkTypes::IdentityToReleases, |_| true)?, UnitEntryTypes::NameReleased)?;
    only_holding(found, |r| Ok(r.identity == identity && release_holds(r, &root)?))
}

/// The readers' rule for a name. Of the grants filed under its hash, take
/// those that hold by themselves and whose names key was not ended. Leave
/// out a grant that was released: a release of the same name by the same
/// identity, at or after the grant, signed by that identity or by a names
/// key that was not ended. The latest of what is left holds the name.
///
/// Only releases by an identity that has a grant are fetched (the link's
/// tag says whose a release is), so releases written by anyone else, in
/// any number, cost a reader nothing.
#[hdk_extern]
pub fn resolve_name(name_hash: Vec<u8>) -> ExternResult<NameStanding> {
    let root = names_root()?;
    let name_base = base(&name_hash, "name_hash")?;
    let mut known = Vec::new();
    let mut grants: Vec<(NameGranted, Record)> = Vec::new();
    for (grant, record) in fetch::<NameGranted>(links_by_tag(name_base.clone(), LinkTypes::NameToGrants, |tag| tag.len() == 64)?, UnitEntryTypes::NameGranted)? {
        if grant.name_hash == name_hash && grant_holds(&grant, &root)? && !ended(&grant.names_key.key, &root, &mut known)? {
            grants.push((grant, record));
        }
    }
    let holders: Vec<Vec<u8>> = grants.iter().map(|(g, _)| g.identity.get_raw_32().to_vec()).collect();
    let by_a_holder = |tag: &[u8]| tag.len() == 96 && holders.iter().any(|h| h.as_slice() == &tag[..32]);
    let mut releases: Vec<NameReleased> = Vec::new();
    for (release, _) in fetch::<NameReleased>(links_by_tag(name_base, LinkTypes::NameToReleases, by_a_holder)?, UnitEntryTypes::NameReleased)? {
        if release.name_hash != name_hash || !release_holds(&release, &root)? {
            continue;
        }
        let counts = match &release.signer {
            ReleaseSigner::Identity => true,
            ReleaseSigner::NamesKey(key) => !ended(&key.key, &root, &mut known)?,
        };
        if counts {
            releases.push(release);
        }
    }
    let mut live: Vec<(NameGranted, Record)> =
        grants.into_iter().filter(|(g, _)| !releases.iter().any(|r| r.identity == g.identity && r.released_at >= g.granted_at)).collect();
    live.sort_by(|(a, _), (b, _)| b.granted_at.cmp(&a.granted_at).then(a.identity.get_raw_32().cmp(b.identity.get_raw_32())));
    let contested = live.iter().any(|(grant, _)| grant.identity != live[0].0.identity);
    Ok(NameStanding { holder: live.into_iter().next().map(|(_, record)| record), contested })
}
