//! The agent_linking zome inside identity v1.6, on a real conductor: a
//! link between an agent here and a key held elsewhere, what a stranger
//! with a coordinator of their own can do to it, and its revocation.

use ed25519_dalek::{Signer, SigningKey};
use flowsta_agent_linking_coordinator::{AgentPair, ExternalLinkInput};
use flowsta_agent_linking_integrity::IsSamePersonEntry;
use holochain::prelude::*;
use holochain::sweettest::*;
use std::path::Path;

async fn dna_with(coordinators: &[(&str, &str)]) -> DnaFile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../workdir-test/flowsta_identity_v1_6.dna");
    let mut dna = SweetDnaFile::from_bundle(&path).await.expect("v1.6/workdir-test/flowsta_identity_v1_6.dna loads (run build.sh first)");
    let release = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/wasm32-unknown-unknown/release");
    let mut zomes = Vec::new();
    let mut wasms = Vec::new();
    for (zome, file) in coordinators {
        let wasm = DnaWasm::from(std::fs::read(release.join(file)).unwrap_or_else(|_| panic!("{file} is built")));
        let hash = holo_hash::WasmHash::with_data(&wasm).await;
        zomes.push((ZomeName::from(*zome), ZomeDef::Wasm(WasmZomeDef::new(hash, Some(vec!["agent_linking_integrity".into()]))).into()));
        wasms.push(wasm);
    }
    dna.update_coordinators(zomes, wasms).await.unwrap();
    dna
}

/// The 78 bytes both sides of a link sign: the two keys, sorted.
fn pair_bytes(a: &AgentPubKey, b: &AgentPubKey) -> Vec<u8> {
    let mut keys = [a.clone(), b.clone()];
    keys.sort();
    keys.iter().flat_map(|k| k.get_raw_39().to_vec()).collect()
}

struct Outside {
    signing: SigningKey,
}
impl Outside {
    fn new() -> Self {
        Outside { signing: SigningKey::generate(&mut rand::rngs::OsRng) }
    }
    fn agent(&self) -> AgentPubKey {
        AgentPubKey::from_raw_32(self.signing.verifying_key().to_bytes().to_vec())
    }
    fn link_with(&self, agent: &AgentPubKey) -> ExternalLinkInput {
        ExternalLinkInput { external_agent: self.agent(), external_signature: Signature(self.signing.sign(&pair_bytes(agent, &self.agent())).to_bytes()), signed_at: None }
    }
    /// A link both sides sign together with a time.
    fn link_with_at(&self, agent: &AgentPubKey, at: i64) -> ExternalLinkInput {
        let mut payload = pair_bytes(agent, &self.agent());
        payload.extend_from_slice(&at.to_be_bytes());
        ExternalLinkInput { external_agent: self.agent(), external_signature: Signature(self.signing.sign(&payload).to_bytes()), signed_at: Some(at) }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_is_its_two_agents_to_make_and_to_end() {
    let ours = dna_with(&[]).await;
    let hostile = dna_with(&[("hostile", "linking_hostile_test.wasm")]).await;
    assert_eq!(ours.dna_hash(), hostile.dna_hash());
    let mut conductor = SweetConductor::standard().await;
    let alice = conductor.setup_app("alice", [&ours]).await.unwrap().into_cells().remove(0);
    let mallory = conductor.setup_app("mallory", [&hostile]).await.unwrap().into_cells().remove(0);
    let (az, mz, mh) = (alice.zome("agent_linking"), mallory.zome("agent_linking"), mallory.zome("hostile"));
    let (alice_key, mallory_key) = (alice.agent_pubkey().clone(), mallory.agent_pubkey().clone());
    let (vault, mallorys_vault) = (Outside::new(), Outside::new());

    let link: ActionHash = conductor.call(&az, "create_external_link", vault.link_with(&alice_key)).await;
    let linked: Vec<AgentPubKey> = conductor.call(&az, "get_linked_agents", vault.agent()).await;
    assert_eq!(linked, vec![alice_key.clone()]);
    let own: ActionHash = conductor.call(&mz, "create_external_link", mallorys_vault.link_with(&mallory_key)).await;

    async fn refused<I: serde::Serialize + std::fmt::Debug, O: serde::de::DeserializeOwned + std::fmt::Debug>(conductor: &SweetConductor, zome: &SweetZome, f: &str, input: I) {
        let r: Result<O, _> = conductor.call_fallible(zome, f, input).await;
        assert!(r.is_err(), "{f} was accepted: {r:?}");
    }
    // A stranger ends the link, takes its lookup links away, files a link
    // of their own under Alice's identity, or replaces the record.
    refused::<_, ActionHash>(&conductor, &mh, "delete_record", link.clone()).await;
    refused::<_, u32>(&conductor, &mh, "remove_lookup_links", vault.agent()).await;
    refused::<_, ActionHash>(&conductor, &mh, "file_link", (vault.agent(), own.clone())).await;
    refused::<_, ActionHash>(&conductor, &mh, "file_link", (vault.agent(), link.clone())).await;
    let mallorys: Record = conductor.call(&mh, "get_record", own.clone()).await;
    let entry: IsSamePersonEntry = mallorys.entry().to_app_option().unwrap().unwrap();
    refused::<_, ActionHash>(&conductor, &mh, "update_link", (link.clone(), entry.clone())).await;
    // Nor is a link's own record updated by its own agent: a change is a new link.
    refused::<_, ActionHash>(&conductor, &mh, "update_link", (own.clone(), entry)).await;

    let linked: Vec<AgentPubKey> = conductor.call(&az, "get_linked_agents", vault.agent()).await;
    assert_eq!(linked, vec![alice_key.clone()], "the link stands");
    let still: bool = conductor.call(&mz, "are_agents_linked", AgentPair { agent_a: mallory_key.clone(), agent_b: mallorys_vault.agent() }).await;
    assert!(still);

    // One of the two ends it.
    let _: ActionHash = conductor.call(&az, "revoke_link", link.clone()).await;
    let linked: Vec<AgentPubKey> = conductor.call(&az, "get_linked_agents", vault.agent()).await;
    assert!(linked.is_empty(), "a revoked link is still read");
}

/// A link signed with a time stays revoked: its old signatures give the
/// same entry again. Linking again takes a new time and a new signature
/// from both. A link signed over the key pair alone (the older form) can
/// be written again by either agent, which is why the time exists.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_link_signed_with_a_time_cannot_be_written_again() {
    let hostile = dna_with(&[("hostile", "linking_hostile_test.wasm")]).await;
    let mut conductor = SweetConductor::standard().await;
    let app = conductor.setup_app("app", [&hostile]).await.unwrap().into_cells().remove(0);
    let (zome, raw) = (app.zome("agent_linking"), app.zome("hostile"));
    let app_key = app.agent_pubkey().clone();
    let (vault, older) = (Outside::new(), Outside::new());
    async fn linked(conductor: &SweetConductor, zome: &SweetZome, of: &Outside) -> usize {
        let found: Vec<AgentPubKey> = conductor.call(zome, "get_linked_agents", of.agent()).await;
        found.len()
    }

    let first: ActionHash = conductor.call(&zome, "create_external_link", vault.link_with_at(&app_key, 1_800_000_000_000)).await;
    assert_eq!(linked(&conductor, &zome, &vault).await, 1);
    let record: Record = conductor.call(&raw, "get_record", first.clone()).await;
    let entry: IsSamePersonEntry = record.entry().to_app_option().unwrap().unwrap();
    assert_eq!((entry.signed_at, entry.created_at), (Some(1_800_000_000_000), 1_800_000_000_000));
    let _: ActionHash = conductor.call(&zome, "revoke_link", first).await;
    assert_eq!(linked(&conductor, &zome, &vault).await, 0);

    // The app writes it again from the signatures it still holds: the same
    // entry, and it stays revoked. With another date in it, it is refused.
    let _: ActionHash = conductor.call(&raw, "write_attestation", entry.clone()).await;
    assert_eq!(linked(&conductor, &zome, &vault).await, 0, "a revoked link came back from its old signatures");
    for changed in [IsSamePersonEntry { created_at: 1_800_000_000_001, ..entry.clone() }, IsSamePersonEntry { signed_at: Some(1_800_000_000_001), created_at: 1_800_000_000_001, ..entry.clone() }, IsSamePersonEntry { signed_at: None, ..entry.clone() }] {
        let r: Result<ActionHash, _> = conductor.call_fallible(&raw, "write_attestation", changed).await;
        assert!(r.is_err(), "an attestation that says something its agents did not sign was written");
    }
    // Both sign again with a new time: linked again.
    let _: ActionHash = conductor.call(&zome, "create_external_link", vault.link_with_at(&app_key, 1_800_000_500_000)).await;
    assert_eq!(linked(&conductor, &zome, &vault).await, 1);

    // The older form, for the record of what it does not give (another
    // agent: one agent links to one identity).
    let other = conductor.setup_app("other", [&hostile]).await.unwrap().into_cells().remove(0);
    let (zome, raw) = (other.zome("agent_linking"), other.zome("hostile"));
    let old: ActionHash = conductor.call(&zome, "create_external_link", older.link_with(other.agent_pubkey())).await;
    let old_entry: IsSamePersonEntry = { let r: Record = conductor.call(&raw, "get_record", old.clone()).await; r.entry().to_app_option().unwrap().unwrap() };
    let _: ActionHash = conductor.call(&zome, "revoke_link", old).await;
    assert_eq!(linked(&conductor, &zome, &older).await, 0);
    let _: ActionHash = conductor.call(&raw, "write_attestation", IsSamePersonEntry { created_at: old_entry.created_at + 1, ..old_entry }).await;
    assert_eq!(linked(&conductor, &zome, &older).await, 1, "the older form is known to come back; if this fails the README is out of date");
}
