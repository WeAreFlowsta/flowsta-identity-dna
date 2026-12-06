//! An identity's device records carried from v1.5 to v1.6, on a real
//! Holochain 0.7.1 conductor with both networks' cells.
//!
//! The records prove themselves (each holds a signed statement, and the
//! rules check the signature, not who wrote the record), so anyone holding
//! them can carry them: the identity's own app, or any node. What changes
//! on the way is only where a record points at another record: those are
//! pointed at the copies, oldest first.
//!
//! Needs both bundles: `./build.sh` in `v1.5` and in `v1.6`.

use devices_coordinator::{
    CancelEnrollmentKeyInput, CarryRemovalInput, EnrollmentKeyInForce, InForceInput, RegisterEnrollmentKeyInput, RemovalForDeviceInput, RemoveDeviceInput,
};
use devices_integrity::{
    certificate_statement, device_hash_of, enrollment_cancel_statement, enrollment_statement, removal_statement, DeviceCertificate, DeviceRemoved,
    EnrollmentCancelled, EnrollmentKey, RemovalSigner, SEVEN_DAYS_MS,
};
use ed25519_dalek::{Signer, SigningKey};
use holochain::prelude::*;
use holochain::sweettest::*;
use std::collections::HashMap;
use std::path::Path;

async fn dna(version: &str) -> DnaFile {
    // v1.6 with the test root key: the same zomes as the one that ships.
    let workdir = if version == "1.6" { "workdir-test" } else { "workdir" };
    let file = format!("../../v{}/{}/flowsta_identity_v{}.dna", version, workdir, version.replace('.', "_"));
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
    SweetDnaFile::from_bundle(&path).await.unwrap_or_else(|e| panic!("the v{version} bundle loads (run its build.sh first): {e:?}"))
}

struct Key {
    signing: SigningKey,
}
impl Key {
    fn new() -> Self {
        Key { signing: SigningKey::generate(&mut rand::rngs::OsRng) }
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

fn decode<T: TryFrom<SerializedBytes, Error = SerializedBytesError>>(record: &Record) -> T {
    record.entry().to_app_option::<T>().ok().flatten().expect("record carries the expected app entry")
}

/// Carries every device record of `identity` from one cell to another:
/// enrollment keys oldest first (a later one names the copy of the one
/// before), then cancellations and removals, each pointed at the copies.
/// Returns how many records it wrote or found already there.
async fn carry(conductor: &SweetConductor, from: &SweetZome, to: &SweetZome, identity: &AgentPubKey) -> usize {
    let mut copy_of: HashMap<ActionHash, ActionHash> = HashMap::new();
    let mut keys: Vec<Record> = conductor.call(from, "get_enrollment_keys", identity.clone()).await;
    keys.sort_by_key(|r| decode::<EnrollmentKey>(r).created_at);
    for record in &keys {
        let k: EnrollmentKey = decode(record);
        let copy: ActionHash = conductor
            .call(to, "register_enrollment_key", RegisterEnrollmentKeyInput {
                identity: k.identity,
                enrollment_key: k.enrollment_key,
                created_at: k.created_at,
                previous: k.previous.map(|p| copy_of.get(&p).expect("an earlier key was carried first").clone()),
                identity_signature: k.identity_signature,
            })
            .await;
        copy_of.insert(record.action_address().clone(), copy);
    }
    let cancellations: Vec<Record> = conductor.call(from, "get_enrollment_cancellations", identity.clone()).await;
    for record in &cancellations {
        let c: EnrollmentCancelled = decode(record);
        let _: ActionHash = conductor
            .call(to, "cancel_enrollment_key", CancelEnrollmentKeyInput {
                identity: c.identity,
                enrollment_record: copy_of.get(&c.enrollment_record).expect("the cancelled key was carried").clone(),
                enrollment_key: c.enrollment_key,
                at: c.at,
                identity_signature: c.identity_signature,
            })
            .await;
    }
    let removals: Vec<Record> = conductor.call(from, "get_removals", identity.clone()).await;
    for record in &removals {
        let r: DeviceRemoved = decode(record);
        let signer = match r.signer {
            RemovalSigner::Enrollment { enrollment_record } => RemovalSigner::Enrollment { enrollment_record: copy_of.get(&enrollment_record).expect("the signing key was carried").clone() },
            other => other,
        };
        let _: ActionHash = conductor
            .call(to, "carry_removal", CarryRemovalInput { identity: r.identity, device_hash: r.device_hash, at: r.at, signer, signature: r.signature })
            .await;
    }
    keys.len() + cancellations.len() + removals.len()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identitys_device_records_are_carried_from_v1_5_as_they_were_signed() {
    let mut conductor = SweetConductor::standard().await;
    let old = conductor.setup_app("identity-1.5", [&dna("1.5").await]).await.unwrap().into_cells().remove(0).zome("devices");
    let new = conductor.setup_app("identity-1.6", [&dna("1.6").await]).await.unwrap().into_cells().remove(0).zome("devices");
    let (identity, e1, e2, e3) = (Key::new(), Key::new(), Key::new(), Key::new());
    let (laptop, phone, tablet, watch) = (Key::new(), Key::new(), Key::new(), Key::new());
    let i = identity.agent();
    let t0: i64 = 1_790_000_000_000;
    let day: i64 = 86_400_000;

    // ── On v1.5: three enrollment keys in a chain, the second cancelled,
    // and a removal by each kind of signer ──
    let enroll = |key: &Key, at: i64, previous: Option<ActionHash>| RegisterEnrollmentKeyInput {
        identity: i.clone(),
        enrollment_key: key.public(),
        created_at: at,
        previous,
        identity_signature: identity.sign(&enrollment_statement(&i, &key.public(), at)),
    };
    let first: ActionHash = conductor.call(&old, "register_enrollment_key", enroll(&e1, t0, None)).await;
    let second: ActionHash = conductor.call(&old, "register_enrollment_key", enroll(&e2, t0 + day, Some(first.clone()))).await;
    let _: ActionHash = conductor
        .call(&old, "cancel_enrollment_key", CancelEnrollmentKeyInput {
            identity: i.clone(),
            enrollment_record: second.clone(),
            enrollment_key: e2.public(),
            at: t0 + 2 * day,
            identity_signature: identity.sign(&enrollment_cancel_statement(&i, &e2.public(), t0 + 2 * day)),
        })
        .await;
    let _: ActionHash = conductor.call(&old, "register_enrollment_key", enroll(&e3, t0 + 3 * day, Some(second.clone()))).await;

    let removal = |device: &Key, at: i64, signer: RemovalSigner, signed_by: &Key| RemoveDeviceInput {
        identity: i.clone(),
        device_key: device.public(),
        at,
        signer,
        signature: signed_by.sign(&removal_statement(&i, &device_hash_of(&device.public()), at)),
    };
    let _: ActionHash = conductor.call(&old, "remove_device", removal(&phone, t0 + day, RemovalSigner::Identity, &identity)).await;
    let _: ActionHash = conductor
        .call(&old, "remove_device", removal(&tablet, t0 + day, RemovalSigner::Enrollment { enrollment_record: first.clone() }, &e1))
        .await;
    let mut certificate = DeviceCertificate {
        identity: i.clone(),
        device_key: laptop.public(),
        install_id: "laptop-1".into(),
        capabilities: "approve,login,read,sign".into(),
        issued_at: t0,
        identity_signature: vec![],
        enrollment_signature: None,
    };
    certificate.identity_signature = identity.sign(&certificate_statement(&certificate));
    let _: ActionHash = conductor.call(&old, "remove_device", removal(&watch, t0 + day, RemovalSigner::Device { certificate }, &laptop)).await;

    // ── Carried ──
    assert_eq!(carry(&conductor, &old, &new, &i).await, 7);

    // Every record on v1.6 says what its original says. Only the pointers
    // from one record to another differ: they name the copies.
    async fn sorted<T: TryFrom<SerializedBytes, Error = SerializedBytesError>>(c: &SweetConductor, z: &SweetZome, f: &str, i: &AgentPubKey, at: fn(&T) -> (i64, Vec<u8>)) -> Vec<T> {
        let records: Vec<Record> = c.call(z, f, i.clone()).await;
        let mut entries: Vec<T> = records.iter().map(decode::<T>).collect();
        entries.sort_by_key(at);
        entries
    }
    let key_at = |k: &EnrollmentKey| (k.created_at, k.enrollment_key.clone());
    let (old_keys, new_keys) = (sorted::<EnrollmentKey>(&conductor, &old, "get_enrollment_keys", &i, key_at).await, sorted::<EnrollmentKey>(&conductor, &new, "get_enrollment_keys", &i, key_at).await);
    assert_eq!(new_keys.len(), 3);
    for (o, n) in old_keys.iter().zip(&new_keys) {
        assert_eq!((&o.identity, &o.enrollment_key, o.created_at, o.effective_at, &o.identity_signature), (&n.identity, &n.enrollment_key, n.created_at, n.effective_at, &n.identity_signature));
        assert_eq!(o.previous.is_some(), n.previous.is_some());
    }
    let removed_at = |r: &DeviceRemoved| (r.at, r.device_hash.clone());
    let (old_removals, new_removals) = (sorted::<DeviceRemoved>(&conductor, &old, "get_removals", &i, removed_at).await, sorted::<DeviceRemoved>(&conductor, &new, "get_removals", &i, removed_at).await);
    assert_eq!(new_removals.len(), 3);
    for (o, n) in old_removals.iter().zip(&new_removals) {
        assert_eq!((&o.identity, &o.device_hash, o.at, &o.signature), (&n.identity, &n.device_hash, n.at, &n.signature));
    }
    let cancelled: Vec<Record> = conductor.call(&new, "get_enrollment_cancellations", i.clone()).await;
    assert_eq!(cancelled.len(), 1);

    // A reader gets the same answers from v1.6 as from v1.5: which key is
    // in force at each time (the cancelled second key never is; the third
    // from seven days after it was made), and which devices were removed.
    for at in [t0 - 1, t0, t0 + 2 * day, t0 + 9 * day, t0 + 3 * day + SEVEN_DAYS_MS, t0 + 30 * day] {
        let ask = || InForceInput { identity: i.clone(), at };
        let before: Option<EnrollmentKeyInForce> = conductor.call(&old, "enrollment_key_in_force", ask()).await;
        let after: Option<EnrollmentKeyInForce> = conductor.call(&new, "enrollment_key_in_force", ask()).await;
        assert_eq!(before.map(|k| (k.enrollment_key, k.effective_at)), after.map(|k| (k.enrollment_key, k.effective_at)), "in force at {at}");
    }
    let third: Option<EnrollmentKeyInForce> = conductor.call(&new, "enrollment_key_in_force", InForceInput { identity: i.clone(), at: t0 + 30 * day }).await;
    assert_eq!(third.unwrap().enrollment_key, e3.public());
    for (device, removed) in [(&phone, true), (&tablet, true), (&watch, true), (&laptop, false)] {
        let found: Option<Record> = conductor.call(&new, "get_removal_for_device", RemovalForDeviceInput { identity: i.clone(), device_key: device.public() }).await;
        assert_eq!(found.is_some(), removed);
    }

    // Carried again (another device of the identity, or a node, doing the
    // same): nothing is written twice.
    assert_eq!(carry(&conductor, &old, &new, &i).await, 7);
    let keys: Vec<Record> = conductor.call(&new, "get_enrollment_keys", i.clone()).await;
    let removals: Vec<Record> = conductor.call(&new, "get_removals", i.clone()).await;
    let cancelled: Vec<Record> = conductor.call(&new, "get_enrollment_cancellations", i.clone()).await;
    assert_eq!((keys.len(), cancelled.len(), removals.len()), (3, 1, 3));

    // A removal changed on the way is refused: the carrier cannot make one up.
    let real = &old_removals[0];
    let forged: Result<ActionHash, _> = conductor
        .call_fallible(&new, "carry_removal", CarryRemovalInput { identity: i.clone(), device_hash: device_hash_of(&laptop.public()), at: real.at, signer: RemovalSigner::Identity, signature: real.signature.clone() })
        .await;
    assert!(format!("{:?}", forged.expect_err("a removal of another device")).contains("not signed by the identity"));
    let found: Option<Record> = conductor.call(&new, "get_removal_for_device", RemovalForDeviceInput { identity: i.clone(), device_key: laptop.public() }).await;
    assert!(found.is_none());
}
