//! Test only. What a stranger can try against the names integrity zome
//! with a coordinator of their own: records written as
//! they are, entries whose bytes are not what their kind holds, deletes,
//! updates, link removals, and links with a base or a tag their record
//! does not name. The sweettests run this beside
//! the real coordinator to check that each is refused.

use hdk::prelude::*;
use names_integrity::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    IntegrityNames(names_integrity::EntryTypes),
}

fn name_base(bytes: &[u8]) -> ExternResult<ExternalHash> {
    base_of(bytes).ok_or(wasm_error!("32 bytes"))
}

/// A grant written as it is given, with its two links.
#[hdk_extern]
pub fn write_grant(grant: NameGranted) -> ExternResult<ActionHash> {
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameGranted(grant.clone())))?;
    create_link(name_base(&grant.name_hash)?, hash.clone(), LinkTypes::NameToGrants, grant.signature.clone())?;
    create_link(grant.identity, hash.clone(), LinkTypes::IdentityToGrants, grant.signature)?;
    Ok(hash)
}

/// A release written as it is given, with its two links.
#[hdk_extern]
pub fn write_release(release: NameReleased) -> ExternResult<ActionHash> {
    let hash = create_entry(&EntryZomes::IntegrityNames(EntryTypes::NameReleased(release.clone())))?;
    create_link(name_base(&release.name_hash)?, hash.clone(), LinkTypes::NameToReleases, release_tag(&release))?;
    create_link(release.identity.clone(), hash.clone(), LinkTypes::IdentityToReleases, release_tag(&release))?;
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
    let links = get_links(LinkQuery::try_new(name_base(&name_hash)?, LinkTypes::NameToGrants)?, GetStrategy::Network)?;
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
    /// "identity-releases" or "ended-key".
    pub kind: String,
    pub tag: Vec<u8>,
}

/// A link of any kind from any base to any record.
#[hdk_extern]
pub fn link(input: LinkInput) -> ExternResult<ActionHash> {
    let kind = match input.kind.as_str() {
        "name-grants" => LinkTypes::NameToGrants,
        "name-releases" => LinkTypes::NameToReleases,
        "identity-grants" => LinkTypes::IdentityToGrants,
        "identity-releases" => LinkTypes::IdentityToReleases,
        _ => LinkTypes::EndedKeyIndex,
    };
    let base: AnyLinkableHash = match input.identity {
        Some(identity) => identity.into(),
        None => name_base(&input.base_32)?.into(),
    };
    create_link(base, input.target, kind, input.tag)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RawInput {
    /// "names-key-ended", "granted" or "released": the kind the entry is
    /// declared as.
    pub kind: String,
    /// The entry's bytes (MessagePack), whatever they hold.
    pub bytes: Vec<u8>,
}

/// An entry declared as one kind whose bytes are anything at all: the
/// way to write a record with fields its kind does not have.
#[hdk_extern]
pub fn write_raw(input: RawInput) -> ExternResult<ActionHash> {
    let unit = match input.kind.as_str() {
        "names-key-ended" => UnitEntryTypes::NamesKeyEnded,
        "granted" => UnitEntryTypes::NameGranted,
        _ => UnitEntryTypes::NameReleased,
    };
    let scoped = ScopedEntryDefIndex::try_from(unit)?;
    let bytes = SerializedBytes::from(UnsafeBytes::from(input.bytes));
    create(CreateInput::new(
        EntryDefLocation::app(scoped.zome_index, scoped.zome_type),
        EntryVisibility::Public,
        Entry::App(AppEntryBytes(bytes)),
        ChainTopOrdering::default(),
    ))
}
