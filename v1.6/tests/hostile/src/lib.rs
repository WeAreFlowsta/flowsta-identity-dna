//! Test only. What a stranger can try against the names integrity zome
//! with a coordinator of their own: records written as they are (no lookup
//! of the names key first), deletes, updates, link removals, and links
//! from a base their record does not name. The sweettests run this beside
//! the real coordinator to check that each is refused.

use hdk::prelude::*;
use names_integrity::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    IntegrityNames(names_integrity::EntryTypes),
}

/// A grant written as it is given, with its two links.
#[hdk_extern]
pub fn write_grant(grant: NameGranted) -> ExternResult<ActionHash> {
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameGranted(grant.clone())))?;
    create_link(base_of(&grant.name_hash), hash.clone(), LinkTypes::NameToGrants, ())?;
    create_link(grant.identity, hash.clone(), LinkTypes::IdentityToGrants, ())?;
    Ok(hash)
}

/// A release written as it is given, with its two links.
#[hdk_extern]
pub fn write_release(release: NameReleased) -> ExternResult<ActionHash> {
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameReleased(release.clone())))?;
    create_link(base_of(&release.name_hash), hash.clone(), LinkTypes::NameToReleases, ())?;
    create_link(release.identity, hash.clone(), LinkTypes::IdentityToReleases, ())?;
    Ok(hash)
}

/// Delete someone's record.
#[hdk_extern]
pub fn delete_record(hash: ActionHash) -> ExternResult<ActionHash> {
    delete_entry(hash)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct UpdateGrantInput {
    pub original: ActionHash,
    pub grant: NameGranted,
}

/// Put another grant in a grant's place.
#[hdk_extern]
pub fn update_grant(input: UpdateGrantInput) -> ExternResult<ActionHash> {
    update_entry(input.original, &EntryZomes::IntegrityNames(EntryTypes::NameGranted(input.grant)))
}

/// Remove every grant link filed under a name.
#[hdk_extern]
pub fn remove_name_links(name_hash: Vec<u8>) -> ExternResult<u32> {
    let links = get_links(LinkQuery::try_new(base_of(&name_hash), LinkTypes::NameToGrants)?, GetStrategy::Network)?;
    for link in &links {
        delete_link(link.create_link_hash.clone(), GetOptions::default())?;
    }
    Ok(links.len() as u32)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct LinkInput {
    /// 32 bytes: a name's hash or a names key (made a base as the zome
    /// does), unless `identity` is given.
    pub base_32: Vec<u8>,
    pub identity: Option<AgentPubKey>,
    pub target: ActionHash,
    /// "name-grants", "name-releases", "identity-grants",
    /// "identity-releases", "names-key" or "ended-key".
    pub kind: String,
}

/// A link of any kind from any base to any record.
#[hdk_extern]
pub fn link(input: LinkInput) -> ExternResult<ActionHash> {
    let kind = match input.kind.as_str() {
        "name-grants" => LinkTypes::NameToGrants,
        "name-releases" => LinkTypes::NameToReleases,
        "identity-grants" => LinkTypes::IdentityToGrants,
        "identity-releases" => LinkTypes::IdentityToReleases,
        "names-key" => LinkTypes::NamesKeyIndex,
        _ => LinkTypes::EndedKeyIndex,
    };
    let base: AnyLinkableHash = match input.identity {
        Some(identity) => identity.into(),
        None => base_of(&input.base_32).into(),
    };
    create_link(base, input.target, kind, ())
}
