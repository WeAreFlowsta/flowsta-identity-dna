//! The names zome of Flowsta Identity DNA v1.6 on a real Holochain 0.7.1
//! conductor, from the packed bundle (`../workdir-test/flowsta_identity_v1_6.dna`:
//! the zomes that ship, under the test root key).
//!
//! Every rule with the write it must refuse, the readers' rule
//! (`resolve_name`), and a stranger's own coordinator (`tests/hostile`,
//! test only) on the same network: same DNA hash, so its writes meet the
//! same rules on every peer.
//!
//! Build first: `./build.sh` in `v1.6`, then in `tests/hostile` with
//! build.sh's RUSTFLAGS: `CARGO_TARGET_DIR=../../target cargo build
//! --release --target wasm32-unknown-unknown`.

use ed25519_dalek::{Signer, SigningKey};
use holochain::prelude::*;
use holochain::sweettest::*;
use names_coordinator::{GrantInput, NameStanding, NamesKeyEndedInput, NamesKeyInput, ReleaseInput};
use names_integrity::{
    granted_statement, name_hash_of, names_key_ended_statement, names_key_statement, released_statement, NameGranted, NameReleased, ReleaseSigner,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const ZOME: &str = "names";

async fn dna_with(coordinators: &[(&str, &str)]) -> DnaFile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../workdir-test/flowsta_identity_v1_6.dna");
    let mut dna = SweetDnaFile::from_bundle(&path).await.expect("v1.6/workdir-test/flowsta_identity_v1_6.dna loads (run build.sh first)");
    let release = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/wasm32-unknown-unknown/release");
    let mut zomes = Vec::new();
    let mut wasms = Vec::new();
    for (zome, file) in coordinators {
        let wasm = DnaWasm::from(std::fs::read(release.join(file)).unwrap_or_else(|_| panic!("{file} is built")));
        let hash = holo_hash::WasmHash::with_data(&wasm).await;
        zomes.push((ZomeName::from(*zome), ZomeDef::Wasm(WasmZomeDef::new(hash, Some(vec!["names_integrity".into()]))).into()));
        wasms.push(wasm);
    }
    dna.update_coordinators(zomes, wasms).await.unwrap();
    dna
}

/// The bundle as it ships, and the same network with a stranger's
/// coordinator beside ours.
async fn dnas() -> (DnaFile, DnaFile) {
    let ours = dna_with(&[(ZOME, "names_coordinator.wasm")]).await;
    let hostile = dna_with(&[(ZOME, "names_coordinator.wasm"), ("hostile", "names_hostile_test.wasm")]).await;
    assert_eq!(ours.dna_hash(), hostile.dna_hash(), "a stranger's coordinator is on the same network");
    (ours, hostile)
}

/// A key held outside the conductor: the root key, a names key, an identity.
struct Key {
    signing: SigningKey,
}
impl Key {
    fn new() -> Self {
        Key { signing: SigningKey::generate(&mut rand::rngs::OsRng) }
    }
    /// The test root key the test bundle's properties name.
    fn root() -> Self {
        let seed: [u8; 32] = Sha256::digest(b"flowsta-names-root-development").into();
        Key { signing: SigningKey::from_bytes(&seed) }
    }
    fn public(&self) -> Vec<u8> {
        self.signing.verifying_key().to_bytes().to_vec()
    }
    fn agent(&self) -> AgentPubKey {
        AgentPubKey::from_raw_32(self.public())
    }
    fn sign(&self, statement: &str) -> Vec<u8> {
        self.signing.sign(statement.as_bytes()).to_bytes().to_vec()
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

fn grant(names: &Key, identity: &Key, name: &str, at: i64) -> GrantInput {
    let hash = name_hash_of(name);
    GrantInput {
        identity: identity.agent(),
        signature: names.sign(&granted_statement(&identity.agent(), &hash, at)),
        name_hash: hash,
        granted_at: at,
        names_key: names.public(),
        name: Some(name.to_string()),
    }
}

fn release(signer: &Key, names_key: Option<&Key>, identity: &Key, name: &str, at: i64) -> ReleaseInput {
    let hash = name_hash_of(name);
    ReleaseInput {
        identity: identity.agent(),
        signature: signer.sign(&released_statement(&identity.agent(), &hash, at)),
        name_hash: hash,
        released_at: at,
        names_key: names_key.map(Key::public),
    }
}

fn names_key(root: &Key, key: &Key, from: i64) -> NamesKeyInput {
    NamesKeyInput { key: key.public(), from, root_signature: root.sign(&names_key_statement(&key.public(), from)) }
}

async fn refused<I: serde::Serialize + std::fmt::Debug>(conductor: &SweetConductor, zome: &SweetZome, f: &str, input: I, expect: &str) {
    let r: Result<ActionHash, _> = conductor.call_fallible(zome, f, input).await;
    let e = format!("{:?}", r.expect_err(&format!("{f} must be refused ({expect})")));
    assert!(e.contains(expect), "{f}: expected \"{expect}\", got {e}");
}

async fn standing(conductor: &SweetConductor, zome: &SweetZome, name: &str) -> (Option<AgentPubKey>, bool) {
    let s: NameStanding = conductor.call(zome, "resolve_name", name_hash_of(name)).await;
    let holder = s.holder.map(|record| record.entry().to_app_option::<NameGranted>().unwrap().unwrap().identity);
    (holder, s.contested)
}

#[derive(serde::Serialize, Debug)]
struct UpdateGrantInput {
    original: ActionHash,
    grant: NameGranted,
}

#[derive(serde::Serialize, Debug)]
struct LinkInput {
    base_32: Vec<u8>,
    identity: Option<AgentPubKey>,
    target: ActionHash,
    kind: String,
}

/// A names key counts only as the root key named it.
#[tokio::test(flavor = "multi_thread")]
async fn a_names_key_is_named_and_ended_by_the_root_key_alone() {
    let (ours, _) = dnas().await;
    let mut conductor = SweetConductor::standard().await;
    let cell = conductor.setup_app("names", [&ours]).await.unwrap().into_cells().remove(0);
    let zome = cell.zome(ZOME);
    let (root, names, stranger) = (Key::root(), Key::new(), Key::new());
    let t = now();

    // Signed by itself, or by anyone who is not the root key: refused.
    refused(&conductor, &zome, "publish_names_key", names_key(&names, &names, t), "not signed by the root key").await;
    refused(&conductor, &zome, "publish_names_key", names_key(&stranger, &names, t), "not signed by the root key").await;
    // The root key's statement for another key or another start does not carry over.
    let mut moved = names_key(&root, &names, t);
    moved.from = t - 1;
    refused(&conductor, &zome, "publish_names_key", moved, "not signed by the root key").await;
    let mut other = names_key(&root, &names, t);
    other.key = stranger.public();
    refused(&conductor, &zome, "publish_names_key", other, "not signed by the root key").await;

    let none: Option<Record> = conductor.call(&zome, "get_names_key", names.public()).await;
    assert!(none.is_none());
    let record: ActionHash = conductor.call(&zome, "publish_names_key", names_key(&root, &names, t)).await;
    let again: ActionHash = conductor.call(&zome, "publish_names_key", names_key(&root, &names, t)).await;
    assert_eq!(record, again, "a names key is written once");
    let found: Option<Record> = conductor.call(&zome, "get_names_key", names.public()).await;
    assert_eq!(found.unwrap().action_address(), &record);

    // Ending it: the root key only, and not at a time still to come.
    let ended = |signer: &Key, at: i64| NamesKeyEndedInput { key: names.public(), at, root_signature: signer.sign(&names_key_ended_statement(&names.public(), at)) };
    refused(&conductor, &zome, "end_names_key", ended(&names, t), "not signed by the root key").await;
    refused(&conductor, &zome, "end_names_key", ended(&stranger, t), "not signed by the root key").await;
    refused(&conductor, &zome, "end_names_key", ended(&root, t + 3_600_000), "a time still to come").await;
    let none: Option<Record> = conductor.call(&zome, "get_names_key_ended", names.public()).await;
    assert!(none.is_none());
    let _: ActionHash = conductor.call(&zome, "end_names_key", ended(&root, t)).await;
    let some: Option<Record> = conductor.call(&zome, "get_names_key_ended", names.public()).await;
    assert!(some.is_some());
}

/// Grants and releases: what is taken, what is refused, and how a name reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_is_held_by_its_latest_grant_that_was_not_released() {
    let (ours, hostile) = dnas().await;
    let mut conductor = SweetConductor::standard().await;
    let cell = conductor.setup_app("names", [&ours]).await.unwrap().into_cells().remove(0);
    let mallory = conductor.setup_app("mallory", [&hostile]).await.unwrap().into_cells().remove(0);
    let (zome, mh) = (cell.zome(ZOME), mallory.zome("hostile"));
    let (root, names, dana, acme, stranger) = (Key::root(), Key::new(), Key::new(), Key::new(), Key::new());
    let t = now() - 60_000;
    let key_record: ActionHash = conductor.call(&zome, "publish_names_key", names_key(&root, &names, t)).await;

    assert_eq!(standing(&conductor, &zome, "dana").await, (None, false));

    // ── What is refused ──
    // A key the root key never named has no record to point at.
    refused(&conductor, &zome, "publish_grant", grant(&stranger, &dana, "dana", t + 1), "no record of that names key").await;
    // Named as the names key's, signed by someone else (a stranger, or the person granting themself a name).
    for forger in [&stranger, &dana] {
        let mut forged = grant(forger, &dana, "dana", t + 1);
        forged.names_key = names.public();
        refused(&conductor, &zome, "publish_grant", forged, "not signed by the names key").await;
    }
    // A true grant with anything in it changed.
    let mut other_identity = grant(&names, &dana, "dana", t + 1);
    other_identity.identity = acme.agent();
    refused(&conductor, &zome, "publish_grant", other_identity, "not signed by the names key").await;
    let mut other_time = grant(&names, &dana, "dana", t + 1);
    other_time.granted_at = t + 2;
    refused(&conductor, &zome, "publish_grant", other_time, "not signed by the names key").await;
    let mut other_name = grant(&names, &dana, "dana", t + 1);
    other_name.name_hash = name_hash_of("acme");
    other_name.name = None;
    refused(&conductor, &zome, "publish_grant", other_name, "not signed by the names key").await;
    // A name spelled out that is not the one granted, or not a name.
    let mut wrong_name = grant(&names, &dana, "dana", t + 1);
    wrong_name.name = Some("acme".into());
    refused(&conductor, &zome, "publish_grant", wrong_name, "does not hash to name_hash").await;
    for bad in ["Dana", "2dana", "da na", ""] {
        let mut bad_name = grant(&names, &dana, "dana", t + 1);
        bad_name.name = Some(bad.into());
        refused(&conductor, &zome, "publish_grant", bad_name, "not in the form of a name").await;
    }
    // Dated before its names key began, or at a time still to come.
    refused(&conductor, &zome, "publish_grant", grant(&names, &dana, "dana", t - 1), "before its names key began").await;
    refused(&conductor, &zome, "publish_grant", grant(&names, &dana, "dana", now() + 3_600_000), "a time still to come").await;
    // A stranger's own write, pointing at something that is not a names key.
    let real: ActionHash = conductor.call(&zome, "publish_grant", grant(&names, &dana, "dana", t + 1)).await;
    let as_written = |key_record: ActionHash, signer: &Key, at: i64| {
        let hash = name_hash_of("dana");
        NameGranted { identity: acme.agent(), signature: signer.sign(&granted_statement(&acme.agent(), &hash, at)), name_hash: hash, granted_at: at, key_record, name: None }
    };
    refused(&conductor, &mh, "write_grant", as_written(real.clone(), &stranger, t + 5), "must name a NamesKey record").await;
    refused(&conductor, &mh, "write_grant", as_written(key_record.clone(), &stranger, t + 5), "not signed by the names key").await;

    // ── What is taken ──
    let again: ActionHash = conductor.call(&zome, "publish_grant", grant(&names, &dana, "dana", t + 1)).await;
    assert_eq!(real, again, "the same grant is written once");
    assert_eq!(standing(&conductor, &zome, "dana").await, (Some(dana.agent()), false));
    let mine: Vec<Record> = conductor.call(&zome, "get_grants_for_identity", dana.agent()).await;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].entry().to_app_option::<NameGranted>().unwrap().unwrap().name.as_deref(), Some("dana"));
    // The same true grant written by a stranger says the same thing.
    let copy = NameGranted { identity: dana.agent(), name_hash: name_hash_of("dana"), granted_at: t + 1, key_record: key_record.clone(), signature: names.sign(&granted_statement(&dana.agent(), &name_hash_of("dana"), t + 1)), name: Some("dana".into()) };
    let _: ActionHash = conductor.call(&mh, "write_grant", copy.clone()).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (Some(dana.agent()), false));

    // ── A stranger cannot unmake or move a record ──
    refused(&conductor, &mh, "delete_record", real.clone(), "cannot be deleted").await;
    refused(&conductor, &mh, "delete_record", key_record.clone(), "cannot be deleted").await;
    refused(&conductor, &mh, "update_grant", UpdateGrantInput { original: real.clone(), grant: copy.clone() }, "cannot be updated").await;
    let r: Result<u32, _> = conductor.call_fallible(&mh, "remove_name_links", name_hash_of("dana")).await;
    assert!(format!("{:?}", r.expect_err("remove_name_links")).contains("cannot be removed"));
    // Dana's grant filed under another name, another identity, or as another kind of record.
    let link = |base_32: Vec<u8>, identity: Option<AgentPubKey>, kind: &str| LinkInput { base_32, identity, target: real.clone(), kind: kind.into() };
    refused(&conductor, &mh, "link", link(name_hash_of("acme"), None, "name-grants"), "start from what its record names").await;
    refused(&conductor, &mh, "link", link(vec![], Some(acme.agent()), "identity-grants"), "start from what its record names").await;
    refused(&conductor, &mh, "link", link(name_hash_of("dana"), None, "name-releases"), "the kind of record it is for").await;
    refused(&conductor, &mh, "link", link(names.public(), None, "names-key"), "the kind of record it is for").await;
    refused(&conductor, &mh, "link", link(names.public(), None, "ended-key"), "the kind of record it is for").await;

    // ── Releases ──
    refused(&conductor, &zome, "publish_release", release(&stranger, None, &dana, "dana", t + 10), "not signed by the identity").await;
    refused(&conductor, &zome, "publish_release", release(&stranger, Some(&names), &dana, "dana", t + 10), "not signed by the names key").await;
    refused(&conductor, &zome, "publish_release", release(&acme, None, &dana, "dana", t + 10), "not signed by the identity").await;
    refused(&conductor, &zome, "publish_release", release(&names, Some(&names), &dana, "dana", now() + 3_600_000), "a time still to come").await;
    refused(&conductor, &zome, "publish_release", release(&names, Some(&names), &dana, "dana", t - 1), "before its names key began").await;
    let bad_signer = NameReleased { identity: dana.agent(), name_hash: name_hash_of("dana"), released_at: t + 10, signer: ReleaseSigner::NamesKey { key_record: real.clone() }, signature: names.sign(&released_statement(&dana.agent(), &name_hash_of("dana"), t + 10)) };
    refused(&conductor, &mh, "write_release", bad_signer, "must name a NamesKey record").await;

    // A release from before the grant ends nothing.
    let _: ActionHash = conductor.call(&zome, "publish_release", release(&dana, None, &dana, "dana", t)).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (Some(dana.agent()), false));
    // The name moves: released by the registry, granted to someone else.
    let _: ActionHash = conductor.call(&zome, "publish_release", release(&names, Some(&names), &dana, "dana", t + 10)).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (None, false), "a released name is nobody's");
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&names, &acme, "dana", t + 20)).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (Some(acme.agent()), false));
    // The person gives it up themself.
    let _: ActionHash = conductor.call(&zome, "publish_release", release(&acme, None, &acme, "dana", t + 30)).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (None, false));
    let releases: Vec<Record> = conductor.call(&zome, "get_releases_for_name", name_hash_of("dana")).await;
    assert_eq!(releases.len(), 3);
    let acmes: Vec<Record> = conductor.call(&zome, "get_releases_for_identity", acme.agent()).await;
    assert_eq!(acmes.len(), 1);

    // ── Two live grants of one name: the latest holds, and the reader is told ──
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&names, &dana, "shared", t + 40)).await;
    assert_eq!(standing(&conductor, &zome, "shared").await, (Some(dana.agent()), false));
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&names, &acme, "shared", t + 50)).await;
    assert_eq!(standing(&conductor, &zome, "shared").await, (Some(acme.agent()), true));
}

/// A names key that was ended counts for nothing, whatever date its
/// statements carry; what the registry signs again with its new key does.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_names_key_no_longer_grants_or_releases() {
    let (ours, _) = dnas().await;
    let mut conductor = SweetConductor::standard().await;
    let cell = conductor.setup_app("names", [&ours]).await.unwrap().into_cells().remove(0);
    let zome = cell.zome(ZOME);
    let (root, stolen, fresh, dana, acme, thief) = (Key::root(), Key::new(), Key::new(), Key::new(), Key::new(), Key::new());
    let t = now() - 60_000;
    let _: ActionHash = conductor.call(&zome, "publish_names_key", names_key(&root, &stolen, t)).await;
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&stolen, &dana, "dana", t + 1)).await;
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&stolen, &acme, "acme", t + 1)).await;
    // The thief, holding the key, takes one name and releases another.
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&stolen, &thief, "dana", t + 100)).await;
    let _: ActionHash = conductor.call(&zome, "publish_release", release(&stolen, Some(&stolen), &acme, "acme", t + 100)).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (Some(thief.agent()), true), "seen as a conflict at once");
    assert_eq!(standing(&conductor, &zome, "acme").await, (None, false));

    // The root key ends the stolen key and names a new one; the registry
    // signs what it holds again.
    let end = now();
    let _: ActionHash = conductor
        .call(&zome, "end_names_key", NamesKeyEndedInput { key: stolen.public(), at: end, root_signature: root.sign(&names_key_ended_statement(&stolen.public(), end)) })
        .await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (None, false), "nothing the ended key signed counts");
    let _: ActionHash = conductor.call(&zome, "publish_names_key", names_key(&root, &fresh, end)).await;
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&fresh, &dana, "dana", end + 1)).await;
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&fresh, &acme, "acme", end + 1)).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (Some(dana.agent()), false));
    assert_eq!(standing(&conductor, &zome, "acme").await, (Some(acme.agent()), false), "the thief's release does not count either");
    // The thief keeps signing, with any date: still nothing.
    let _: ActionHash = conductor.call(&zome, "publish_grant", grant(&stolen, &thief, "dana", end + 2)).await;
    assert_eq!(standing(&conductor, &zome, "dana").await, (Some(dana.agent()), false));
}

/// A grant written on one conductor is read, and checked, on another.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_is_found_from_another_conductor() {
    let (ours, hostile) = dnas().await;
    let mut conductors = SweetConductorBatch::standard(2).await;
    let writer = conductors[0].setup_app("names", [&ours]).await.unwrap().into_cells().remove(0);
    let reader = conductors[1].setup_app("names", [&hostile]).await.unwrap().into_cells().remove(0);
    conductors.exchange_peer_info().await;
    let (root, names, dana) = (Key::root(), Key::new(), Key::new());
    let t = now() - 60_000;
    let _: ActionHash = conductors[0].call(&writer.zome(ZOME), "publish_names_key", names_key(&root, &names, t)).await;
    let _: ActionHash = conductors[0].call(&writer.zome(ZOME), "publish_grant", grant(&names, &dana, "dana", t + 1)).await;
    await_consistency([&writer, &reader]).await.expect("the grant reaches the reader");
    assert_eq!(standing(&conductors[1], &reader.zome(ZOME), "dana").await, (Some(dana.agent()), false));
    let found: Option<Record> = conductors[1].call(&reader.zome(ZOME), "get_names_key", names.public()).await;
    assert!(found.is_some());
}
