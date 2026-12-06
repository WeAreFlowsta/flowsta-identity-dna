//! Test only. What a stranger can try against the agent_linking integrity
//! zome with a coordinator of their own. The sweettests run this beside
//! the real coordinators.

use flowsta_agent_linking_integrity::*;
use hdk::prelude::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    Integrity(flowsta_agent_linking_integrity::EntryTypes),
}

/// Delete someone else's record.
#[hdk_extern]
pub fn delete_record(hash: ActionHash) -> ExternResult<ActionHash> {
    delete_entry(hash)
}

/// Replace a link's record by an update to an entry of the caller's own.
#[hdk_extern]
pub fn update_link(input: (ActionHash, IsSamePersonEntry)) -> ExternResult<ActionHash> {
    update_entry(input.0, &EntryZomes::Integrity(EntryTypes::IsSamePerson(input.1)))
}

/// File any record under any agent as one of its links.
#[hdk_extern]
pub fn file_link(input: (AgentPubKey, ActionHash)) -> ExternResult<ActionHash> {
    create_link(input.0, input.1, LinkTypes::AgentToIsSamePerson, ())
}

/// Remove every lookup link of an agent.
#[hdk_extern]
pub fn remove_lookup_links(agent: AgentPubKey) -> ExternResult<u32> {
    let links = get_links(LinkQuery::try_new(agent, LinkTypes::AgentToIsSamePerson)?, GetStrategy::Network)?;
    for link in &links {
        delete_link(link.create_link_hash.clone(), GetOptions::default())?;
    }
    Ok(links.len() as u32)
}

#[hdk_extern]
pub fn get_record(hash: ActionHash) -> ExternResult<Record> {
    get(hash, GetOptions::default())?.ok_or(wasm_error!("not found"))
}

/// Write an attestation as given, with its two lookup links.
#[hdk_extern]
pub fn write_attestation(entry: IsSamePersonEntry) -> ExternResult<ActionHash> {
    let hash = create_entry(&EntryZomes::Integrity(EntryTypes::IsSamePerson(entry.clone())))?;
    create_link(entry.agent_a, hash.clone(), LinkTypes::AgentToIsSamePerson, ())?;
    create_link(entry.agent_b, hash.clone(), LinkTypes::AgentToIsSamePerson, ())?;
    Ok(hash)
}
