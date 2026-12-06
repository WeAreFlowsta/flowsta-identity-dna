//! Test only. What a stranger can try against the devices integrity zome
//! with a coordinator of their own: links from an identity or a device
//! their record does not name, and deletes.

use hdk::prelude::*;

#[derive(Serialize, Deserialize, Debug)]
pub struct DeviceLinkInput {
    /// Where the link starts: an identity, or (for "removed-index") the
    /// index base of this identity and `device_hash`.
    pub identity: AgentPubKey,
    pub device_hash: Vec<u8>,
    pub target: ActionHash,
    /// "enrollment", "cancellation", "removal" or "removed-index".
    pub kind: String,
}

/// A devices link of any kind from any identity to any record.
#[hdk_extern]
pub fn device_link(input: DeviceLinkInput) -> ExternResult<ActionHash> {
    use devices_integrity::LinkTypes as D;
    match input.kind.as_str() {
        "enrollment" => create_link(input.identity, input.target, D::IdentityToEnrollmentKeys, ()),
        "cancellation" => create_link(input.identity, input.target, D::IdentityToCancellations, ()),
        "removal" => create_link(input.identity, input.target, D::IdentityToRemovals, ()),
        _ => create_link(
            devices_integrity::removed_device_base(&input.identity, &input.device_hash).ok_or(wasm_error!("32 bytes"))?,
            input.target,
            D::RemovedDeviceIndex,
            (),
        ),
    }
}

/// Delete someone's record.
#[hdk_extern]
pub fn delete_record(hash: ActionHash) -> ExternResult<ActionHash> {
    delete_entry(hash)
}
