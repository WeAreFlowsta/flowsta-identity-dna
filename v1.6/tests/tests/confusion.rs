//! A record of one kind read as another kind.
//!
//! Holochain decodes a fetched record's bytes without looking at what kind
//! of entry the record was written as, and a decoder ignores fields it does
//! not know. So a record that is valid as one kind, with extra fields, can
//! be read as another kind that it was never checked as. These are the
//! attacks that follow, written by a stranger with a coordinator of their
//! own. Each must be refused.

use ed25519_dalek::{Signer, SigningKey};
use holochain::prelude::*;
use holochain::sweettest::*;
use names_coordinator::{GrantInput, NameStanding};
use names_integrity::{granted_statement, name_hash_of, names_key_statement, released_statement, NameGranted, NameReleased, NamesKey, ReleaseSigner};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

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

struct Key(SigningKey);
impl Key {
    fn new() -> Self {
        Key(SigningKey::generate(&mut rand::rngs::OsRng))
    }
    fn root() -> Self {
        let seed: [u8; 32] = Sha256::digest(b"flowsta-names-root-development").into();
        Key(SigningKey::from_bytes(&seed))
    }
    fn public(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }
    fn agent(&self) -> AgentPubKey {
        AgentPubKey::from_raw_32(self.public())
    }
    fn sign(&self, statement: &str) -> Vec<u8> {
        self.0.sign(statement.as_bytes()).to_bytes().to_vec()
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

#[derive(serde::Serialize, Debug)]
struct LinkInput {
    base_32: Vec<u8>,
    identity: Option<AgentPubKey>,
    target: ActionHash,
    kind: String,
    tag: Vec<u8>,
}

#[derive(serde::Serialize, Debug)]
struct RawInput {
    kind: String,
    bytes: Vec<u8>,
}

fn raw<T: serde::Serialize + std::fmt::Debug>(kind: &str, entry: &T) -> RawInput {
    RawInput { kind: kind.into(), bytes: holochain_serialized_bytes::encode(entry).unwrap() }
}

async fn holder(conductor: &SweetConductor, zome: &SweetZome, name: &str) -> Option<AgentPubKey> {
    let s: NameStanding = conductor.call(zome, "resolve_name", name_hash_of(name)).await;
    s.holder.map(|record| record.entry().to_app_option::<NameGranted>().unwrap().unwrap().identity)
}

/// A release the thief signs for themself (anyone may give a name up),
/// carrying the fields of a grant as well: if a reader took it for a
/// grant, the thief would hold the name with no names key's signature.
#[derive(serde::Serialize, Debug)]
struct ReleaseThatLooksLikeAGrant {
    identity: AgentPubKey,
    name_hash: Vec<u8>,
    released_at: i64,
    signer: &'static str,
    signature: Vec<u8>,
    // What a NameGranted holds besides.
    granted_at: i64,
    names_key: NamesKey,
    name: Option<String>,
}

/// The root key's real ending of some other key, carrying nothing extra:
/// filed under a key it does not name, it would end that key instead.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_is_read_as_the_kind_it_was_written_as() {
    let ours = dna_with(&[("names", "names_coordinator.wasm")]).await;
    let hostile = dna_with(&[("names", "names_coordinator.wasm"), ("hostile", "names_hostile_test.wasm")]).await;
    let mut conductor = SweetConductor::standard().await;
    let cell = conductor.setup_app("names", [&ours]).await.unwrap().into_cells().remove(0);
    let mallory = conductor.setup_app("mallory", [&hostile]).await.unwrap().into_cells().remove(0);
    let (zome, mh) = (cell.zome("names"), mallory.zome("hostile"));
    let (root, names, dana, thief) = (Key::root(), Key::new(), Key::new(), Key::new());
    let t = now() - 60_000;
    let key = NamesKey { key: names.public(), from: t, root_signature: root.sign(&names_key_statement(&names.public(), t)) };
    let hash = name_hash_of("dana");
    let _: ActionHash = conductor
        .call(&zome, "publish_grant", GrantInput {
            identity: dana.agent(),
            signature: names.sign(&granted_statement(&dana.agent(), &hash, t + 1)),
            name_hash: hash.clone(),
            granted_at: t + 1,
            names_key: key.clone(),
            name: Some("dana".into()),
        })
        .await;
    assert_eq!(holder(&conductor, &zome, "dana").await, Some(dana.agent()));

    // 1. A record with fields its kind does not have is refused where it
    //    is written.
    let signature = thief.sign(&released_statement(&thief.agent(), &hash, t + 50));
    let disguise = ReleaseThatLooksLikeAGrant {
        identity: thief.agent(),
        name_hash: hash.clone(),
        released_at: t + 50,
        signer: "Identity",
        signature: signature.clone(),
        granted_at: t + 50,
        names_key: key.clone(),
        name: None,
    };
    let host: Result<ActionHash, _> = conductor.call_fallible(&mh, "write_raw", raw("released", &disguise)).await;
    assert!(host.is_err(), "a release with a grant's fields was written: {host:?}");

    // 2. An honest record of one kind, linked where another kind is read:
    //    the thief's own (valid) release filed as a grant of the name.
    let release = NameReleased { identity: thief.agent(), name_hash: hash.clone(), released_at: t + 50, signer: ReleaseSigner::Identity, signature: signature.clone() };
    let release_hash: ActionHash = conductor.call(&mh, "write_release", release).await;
    for tag in [signature.clone(), vec![]] {
        let linked: Result<ActionHash, _> = conductor
            .call_fallible(&mh, "link", LinkInput { base_32: hash.clone(), identity: None, target: release_hash.clone(), kind: "name-grants".into(), tag })
            .await;
        assert!(format!("{:?}", linked.expect_err("a release filed as a grant")).contains("the kind of record it is for"));
    }
    // 3. A grant filed as the ending of its own names key: it would end
    //    the key for every reader, for good.
    let grant_record: Vec<Record> = conductor.call(&zome, "get_grants_for_name", hash.clone()).await;
    let as_ending: Result<ActionHash, _> = conductor
        .call_fallible(&mh, "link", LinkInput { base_32: names.public(), identity: None, target: grant_record[0].action_address().clone(), kind: "ended-key".into(), tag: key.root_signature.clone() })
        .await;
    assert!(format!("{:?}", as_ending.expect_err("a grant filed as the end of a names key")).contains("the kind of record it is for"));
    let ended: Option<Record> = conductor.call(&zome, "get_names_key_ended", names.public()).await;
    assert!(ended.is_none());

    assert_eq!(holder(&conductor, &zome, "dana").await, Some(dana.agent()), "the name was taken");
}
