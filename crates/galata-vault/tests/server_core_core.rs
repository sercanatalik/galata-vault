//! The core with no HTTP (`specs/server-core`): signed canonical requests
//! passed straight to `Core::call`, as the SDK's embedded transport passes
//! them.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use galata_vault::backend::Store;
use galata_vault::backend::{JournalRecord, SqliteStore, StoreConfig};
use galata_vault::keys::kem_proof;
use galata_vault::keys::{
    FullBundle, NodeKey, OwnerKeys, TokenKeys, seal_for_scope, seal_owner_bundle,
};
use galata_vault::proto::api::{
    Capabilities, CreateVaultRequest, ErrorBody, KemProof, RegisterTokenKemRequest,
    RegisterTokenRequest, RotationRequest, Scope, TokenSelf, VaultStatus,
};
use galata_vault::proto::children::ChildrenRecord;
use galata_vault::proto::descriptor::Descriptor;
use galata_vault::proto::ids::Hash32;
use galata_vault::proto::sig::SignedRequest;
use galata_vault::seal::Writer;
use galata_vault::server_core::{
    CanonicalRequest, Clock, Core, CoreResponse, FileJournal, Journal, Policy,
};

const T0: i64 = 1_757_500_000;

struct Fixed(AtomicI64);

impl Clock for Fixed {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A file journal whose writes can be made to fail.
struct Switch {
    inner: FileJournal,
    down: AtomicBool,
}

impl Journal for Switch {
    fn put(&self, record: &JournalRecord) -> Result<(), String> {
        if self.down.load(Ordering::SeqCst) {
            return Err("journal unreachable".into());
        }
        self.inner.put(record)
    }
    fn list_after(&self, after: u64) -> Result<Vec<JournalRecord>, String> {
        self.inner.list_after(after)
    }
    fn check(&self) -> Result<(), String> {
        self.inner.check()
    }
    fn describe(&self) -> String {
        "switchable".into()
    }
}

struct Node {
    owner: OwnerKeys,
    full: FullBundle,
    descriptor: Descriptor,
}

struct Fixture {
    core: Core,
    store: Arc<SqliteStore>,
    journal: Arc<Switch>,
}

fn open(dir: &Path) -> Fixture {
    let store = Arc::new(SqliteStore::open(StoreConfig::new(dir.join("vault.db"))).unwrap());
    let journal = Arc::new(Switch {
        inner: FileJournal::open(dir.join("journal-root")).unwrap(),
        down: AtomicBool::new(false),
    });
    let core = Core::open(
        store.clone(),
        journal.clone(),
        Policy::default(),
        Arc::new(Fixed(AtomicI64::new(T0))),
    )
    .unwrap();
    Fixture {
        core,
        store,
        journal,
    }
}

/// Who signs a request, if anyone.
#[derive(Clone, Copy)]
enum By<'a> {
    Nobody,
    Owner(&'a OwnerKeys),
    Token(&'a TokenKeys),
}

/// A request as a transport hands it over: signed over exactly these bytes.
fn call(
    core: &Core,
    by: By<'_>,
    method: &str,
    path: &str,
    body: &[u8],
    create: bool,
) -> CoreResponse {
    let if_none_match = create.then_some("*");
    let signed = SignedRequest {
        method,
        path_and_query: path,
        body,
        if_match: None,
        if_none_match,
    };
    let authorization = match by {
        By::Nobody => None,
        By::Owner(o) => Some(o.sign_request(&signed, T0).to_header_value()),
        By::Token(t) => Some(t.sign_request(&signed, T0).to_header_value()),
    };
    core.call(CanonicalRequest {
        method,
        path_and_query: path,
        authorization: authorization.as_deref(),
        if_match: None,
        if_none_match,
        body,
    })
}

fn code(response: &CoreResponse) -> String {
    let body: ErrorBody = serde_json::from_slice(&response.body).unwrap();
    serde_json::to_value(body.error)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

fn create(core: &Core) -> Node {
    create_with(core, FullBundle::generate(1))
}

fn create_hybrid(core: &Core) -> Node {
    create_with(core, FullBundle::generate_hybrid(1).unwrap())
}

fn create_with(core: &Core, full: FullBundle) -> Node {
    let owner = NodeKey::generate().owner();
    let descriptor = full.descriptor(owner.vault_id(), Hash32([0; 32]), T0);
    let request = CreateVaultRequest::new(
        owner.vault_id(),
        owner.sign_pub(),
        owner.box_pub(),
        owner.sign_descriptor(&descriptor),
        seal_owner_bundle(&owner, &full).unwrap(),
    );
    let body = serde_json::to_vec(&request).unwrap();
    let r = call(core, By::Owner(&owner), "POST", "/v1/vaults", &body, false);
    assert_eq!(r.status, 201, "{r:?}");
    Node {
        owner,
        full,
        descriptor,
    }
}

fn registration(v: &Node, t: &TokenKeys, scope: Scope) -> Vec<u8> {
    serde_json::to_vec(
        &RegisterTokenRequest::new(
            t.id(),
            t.auth_pub(),
            t.box_pub(),
            scope,
            0,
            None,
            1,
            seal_for_scope(&v.owner, &t.box_pub().into(), &t.id(), scope, &v.full).unwrap(),
        )
        .with_record(
            v.owner
                .sign_token_record(&t.id(), scope.code(), &t.box_pub()),
        ),
    )
    .unwrap()
}

fn mint(core: &Core, v: &Node, scope: Scope) -> TokenKeys {
    let t = TokenKeys::generate(v.owner.vault_id());
    let body = registration(v, &t, scope);
    let r = call(
        core,
        By::Owner(&v.owner),
        "POST",
        "/v1/tokens",
        &body,
        false,
    );
    assert_eq!(r.status, 201, "{r:?}");
    t
}

#[test]
fn the_default_policy_asks_for_no_challenge_and_announces_no_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let r = call(&f.core, By::Nobody, "GET", "/v1/capabilities", b"", false);
    let caps: Capabilities = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((caps.proof_of_work, caps.idle_expiry_days), (None, None));

    let v = create(&f.core);
    let r = call(&f.core, By::Owner(&v.owner), "GET", "/v1/vault", b"", false);
    assert_eq!((r.status, r.expires_at), (200, None));

    let r = call(&f.core, By::Nobody, "POST", "/v1/challenges", b"{}", false);
    assert_eq!((r.status, code(&r)), (404, "not_found".into()));
}

#[test]
fn a_bad_signature_is_the_uniform_401_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let v = create(&f.core);
    let t = TokenKeys::generate(v.owner.vault_id());
    let signed_for = registration(&v, &t, Scope::Meta);
    let sent = registration(&v, &t, Scope::Admin);
    let signed = SignedRequest::new("POST", "/v1/tokens", &signed_for);
    let authorization = v.owner.sign_request(&signed, T0).to_header_value();
    let r = f.core.call(CanonicalRequest {
        method: "POST",
        path_and_query: "/v1/tokens",
        authorization: Some(&authorization),
        if_match: None,
        if_none_match: None,
        body: &sent,
    });
    assert_eq!((r.status, code(&r)), (401, "unauthorized".into()));
    let r = call(&f.core, By::Token(&t), "GET", "/v1/tokens/self", b"", false);
    assert_eq!(r.status, 401, "no token was registered");
}

#[test]
fn a_replayed_request_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let v = create(&f.core);
    let signed = SignedRequest::new("GET", "/v1/vault", b"");
    let authorization = v.owner.sign_request(&signed, T0).to_header_value();
    let request = CanonicalRequest {
        method: "GET",
        path_and_query: "/v1/vault",
        authorization: Some(&authorization),
        if_match: None,
        if_none_match: None,
        body: b"",
    };
    assert_eq!(f.core.call(request).status, 200);
    let again = f.core.call(request);
    assert_eq!((again.status, code(&again)), (401, "unauthorized".into()));
}

#[test]
fn a_journal_failure_is_unavailable_and_the_token_stays_valid() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let v = create(&f.core);
    let t = mint(&f.core, &v, Scope::Read);
    f.journal.down.store(true, Ordering::SeqCst);
    let path = format!("/v1/tokens/{}", t.id().to_hex());
    let r = call(&f.core, By::Owner(&v.owner), "DELETE", &path, b"", false);
    assert_eq!((r.status, code(&r)), (503, "unavailable".into()));
    let r = call(&f.core, By::Token(&t), "GET", "/v1/tokens/self", b"", false);
    assert_eq!(r.status, 200, "the revocation was rolled back");
}

#[test]
fn an_older_database_is_caught_up_when_the_core_opens() {
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("backup.db");
    let (v, t) = {
        let f = open(dir.path());
        let v = create(&f.core);
        let t = mint(&f.core, &v, Scope::Read);
        f.store.checkpoint().unwrap();
        std::fs::copy(dir.path().join("vault.db"), &backup).unwrap();
        let path = format!("/v1/tokens/{}", t.id().to_hex());
        let r = call(&f.core, By::Owner(&v.owner), "DELETE", &path, b"", false);
        assert_eq!(r.status, 200);
        (v, t)
    };
    for stale in ["vault.db-wal", "vault.db-shm"] {
        let _ = std::fs::remove_file(dir.path().join(stale));
    }
    std::fs::copy(&backup, dir.path().join("vault.db")).unwrap();

    let f = open(dir.path());
    assert_eq!(f.core.replayed(), 1, "the revocation, from the journal");
    let r = call(&f.core, By::Token(&t), "GET", "/v1/tokens/self", b"", false);
    assert_eq!(r.status, 401);
    let r = call(&f.core, By::Owner(&v.owner), "GET", "/v1/vault", b"", false);
    assert_eq!(r.status, 200);
}

#[test]
fn quotas_apply_under_the_default_policy() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let v = create(&f.core);
    let writer = Writer {
        descriptor: &v.descriptor,
        name_key: &v.full.name_key,
        writer: &v.full.secret_writer,
    };
    let record = writer.secret("BIG", &[b'x'; 20 * 1024], 1, T0).unwrap();
    let body = serde_json::to_vec(&record.put_request().unwrap()).unwrap();
    let path = format!("/v1/secrets/{}", record.name_hmac.to_hex());
    let r = call(&f.core, By::Owner(&v.owner), "PUT", &path, &body, true);
    assert_eq!((r.status, code(&r)), (413, "value_too_large".into()));
    let r = call(&f.core, By::Owner(&v.owner), "GET", &path, b"", false);
    assert_eq!(r.status, 404, "nothing was stored");
}

#[test]
fn unknown_paths_and_methods_are_refused_as_the_router_refused_them() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    for (method, path, status, error) in [
        ("GET", "/v2/vault", 404, "not_found"),
        ("GET", "/v1/secrets/", 404, "not_found"),
        ("GET", "/v1/tokens", 400, "invalid_request"),
        ("DELETE", "/v1/tokens/self", 400, "invalid_request"),
        ("GET", "/v1/vault", 401, "unauthorized"),
    ] {
        let r = call(&f.core, By::Nobody, method, path, b"", false);
        assert_eq!(
            (r.status, code(&r)),
            (status, error.into()),
            "{method} {path}"
        );
    }
}

// ------------------------------------------------------------ hybrid vaults

fn hybrid_registration(v: &Node, t: &TokenKeys, scope: Scope) -> RegisterTokenRequest {
    let kem_pub = t.kem_pub().unwrap();
    RegisterTokenRequest::new(
        t.id(),
        t.auth_pub(),
        t.box_pub(),
        scope,
        0,
        None,
        1,
        seal_for_scope(&v.owner, &kem_pub.clone().into(), &t.id(), scope, &v.full).unwrap(),
    )
    .with_record(
        v.owner
            .sign_token_record(&t.id(), scope.code(), &t.box_pub()),
    )
    .with_kem(
        kem_pub.clone(),
        v.owner
            .sign_token_kem_record(&t.id(), scope.code(), &kem_pub),
    )
}

fn post(core: &Core, v: &Node, path: &str, body: &impl serde::Serialize) -> CoreResponse {
    let body = serde_json::to_vec(body).unwrap();
    call(core, By::Owner(&v.owner), "POST", path, &body, false)
}

#[test]
fn a_hybrid_vault_takes_only_hybrid_bundles_and_tokens_with_a_signed_hybrid_key() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    assert!(
        serde_json::from_slice::<Capabilities>(
            &call(&f.core, By::Nobody, "GET", "/v1/capabilities", b"", false).body
        )
        .unwrap()
        .formats
        .unwrap()
        .hybrid()
    );

    // A hybrid descriptor over an owner bundle sealed the classical way:
    // signed for the right vault and generation, and plainly not an age
    // file.
    let owner = NodeKey::generate().owner();
    let full = FullBundle::generate_hybrid(1).unwrap();
    let descriptor = full.descriptor(owner.vault_id(), Hash32([0; 32]), T0);
    assert!(descriptor.is_hybrid());
    let request = CreateVaultRequest::new(
        owner.vault_id(),
        owner.sign_pub(),
        owner.box_pub(),
        owner.sign_descriptor(&descriptor),
        seal_owner_bundle(&owner, &FullBundle::generate(1)).unwrap(),
    );
    let body = serde_json::to_vec(&request).unwrap();
    let r = call(
        &f.core,
        By::Owner(&owner),
        "POST",
        "/v1/vaults",
        &body,
        false,
    );
    assert_eq!((r.status, code(&r)), (400, "invalid_request".into()));

    let v = create_hybrid(&f.core);
    let t = TokenKeys::generate(v.owner.vault_id());
    let good = hybrid_registration(&v, &t, Scope::Read);

    // No hybrid key at all, as a client before hybrid vaults would send.
    let mut bare = good.clone();
    (bare.kem_pub, bare.kem_record_sig) = (None, None);
    let r = post(&f.core, &v, "/v1/tokens", &bare);
    assert_eq!((r.status, code(&r)), (400, "invalid_request".into()));
    // The key without the owner's record of it.
    let mut unsigned = good.clone();
    unsigned.kem_record_sig = None;
    let r = post(&f.core, &v, "/v1/tokens", &unsigned);
    assert_eq!((r.status, code(&r)), (400, "invalid_request".into()));
    // A record for another key.
    let other = TokenKeys::generate(v.owner.vault_id()).kem_pub().unwrap();
    let mut swapped = good.clone();
    swapped.kem_pub = Some(other);
    let r = post(&f.core, &v, "/v1/tokens", &swapped);
    assert_eq!(code(&r), "bad_signature");
    // A bundle sealed to the box key, in a hybrid vault.
    let classical = FullBundle::generate(1);
    let mut boxed = good.clone();
    boxed.bundle = seal_for_scope(
        &v.owner,
        &t.box_pub().into(),
        &t.id(),
        Scope::Read,
        &classical,
    )
    .unwrap();
    let r = post(&f.core, &v, "/v1/tokens", &boxed);
    assert_eq!((r.status, code(&r)), (400, "invalid_request".into()));
    assert!(f.store.token_by_id(&t.id()).unwrap().is_none());

    let r = post(&f.core, &v, "/v1/tokens", &good);
    assert_eq!(r.status, 201, "{r:?}");
    let row = f.store.token_by_id(&t.id()).unwrap().unwrap();
    assert_eq!(row.kem_pub, good.kem_pub);
    assert_eq!(row.kem_record_sig, good.kem_record_sig);
    // The owner's list carries the key and the record; the token is told it
    // has nothing to register.
    let r = call(&f.core, By::Owner(&v.owner), "GET", "/v1/vault", b"", false);
    let status: VaultStatus = serde_json::from_slice(&r.body).unwrap();
    let listed = &status.tokens.unwrap()[0];
    assert_eq!(
        (&listed.kem_pub, &listed.kem_record_sig),
        (&good.kem_pub, &good.kem_record_sig)
    );
    assert!(listed.hybrid_ready(1));
    let r = call(&f.core, By::Token(&t), "GET", "/v1/tokens/self", b"", false);
    assert!(
        serde_json::from_slice::<TokenSelf>(&r.body)
            .unwrap()
            .kem_registered
    );
}

#[test]
fn a_token_registers_its_own_hybrid_key_once() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let v = create(&f.core);
    let t = mint(&f.core, &v, Scope::Read);
    let other = mint(&f.core, &v, Scope::Read);
    let me = |t: &TokenKeys| -> TokenSelf {
        let r = call(&f.core, By::Token(t), "GET", "/v1/tokens/self", b"", false);
        serde_json::from_slice(&r.body).unwrap()
    };
    assert!(!me(&t).kem_registered);
    let request = |t: &TokenKeys, generation: u32| {
        let bundle = t
            .open_bundle(&me(t).bundle, &v.owner.sign_pub(), Scope::Read, 1, false)
            .unwrap();
        let kem_pub = t.kem_pub().unwrap();
        let proof = kem_proof(&bundle, &v.owner.vault_id(), &t.id(), &kem_pub).unwrap();
        assert_eq!(proof.generation, 1);
        serde_json::to_vec(&RegisterTokenKemRequest::new(
            kem_pub,
            KemProof::new(generation, proof.mac),
        ))
        .unwrap()
    };
    let put =
        |by: By<'_>, body: &[u8]| call(&f.core, by, "PUT", "/v1/tokens/self/kem", body, false);

    // Only a token registers one, and only for the current generation.
    let r = put(By::Owner(&v.owner), &request(&t, 1));
    assert_eq!((r.status, code(&r)), (400, "invalid_request".into()));
    let r = put(By::Token(&t), &request(&t, 2));
    assert_eq!((r.status, code(&r)), (409, "stale_generation".into()));
    assert!(
        f.store
            .token_by_id(&t.id())
            .unwrap()
            .unwrap()
            .kem_pub
            .is_none()
    );

    let r = put(By::Token(&t), &request(&t, 1));
    assert_eq!(r.status, 200, "{r:?}");
    assert!(
        serde_json::from_slice::<TokenSelf>(&r.body)
            .unwrap()
            .kem_registered
    );
    assert!(me(&t).kem_registered && !me(&other).kem_registered);
    // Once: neither the same key nor another replaces it.
    let r = put(By::Token(&t), &request(&t, 1));
    assert_eq!((r.status, code(&r)), (409, "conflict".into()));
    // A registration is the caller's own: the other token's row is
    // untouched, and the owner's list shows the key with its proof.
    assert!(
        f.store
            .token_by_id(&other.id())
            .unwrap()
            .unwrap()
            .kem_pub
            .is_none()
    );
    let r = call(&f.core, By::Owner(&v.owner), "GET", "/v1/vault", b"", false);
    let status: VaultStatus = serde_json::from_slice(&r.body).unwrap();
    let tokens = status.tokens.unwrap();
    let listed = tokens.iter().find(|x| x.token_id == t.id()).unwrap();
    assert_eq!(listed.kem_pub, Some(t.kem_pub().unwrap()));
    assert!(listed.kem_record_sig.is_none() && listed.kem_proof.is_some());
    assert!(listed.hybrid_ready(1) && !listed.hybrid_ready(2));
    let unready = tokens.iter().find(|x| x.token_id == other.id()).unwrap();
    assert!(!unready.hybrid_ready(1));
}

/// A rotation batch with no records, to a generation with these keys.
fn rotation(f: &Fixture, v: &Node, next: &FullBundle) -> RotationRequest {
    let row = f.store.vault_by_id(&v.owner.vault_id()).unwrap().unwrap();
    let descriptor = next.descriptor(v.owner.vault_id(), v.descriptor.hash(), T0);
    RotationRequest::new(
        1,
        row.revision,
        v.owner.sign_descriptor(&descriptor),
        seal_owner_bundle(&v.owner, next).unwrap(),
        vec![],
        vec![],
        vec![],
        vec![],
    )
}

#[test]
fn a_hybrid_vault_never_rotates_back_to_a_classical_generation() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let v = create_hybrid(&f.core);
    // Owner-signed, linked by hash, complete: and classical.
    let back = rotation(&f, &v, &FullBundle::generate(2));
    let r = post(&f.core, &v, "/v1/vault/rotations", &back);
    assert_eq!((r.status, code(&r)), (422, "key_mismatch".into()), "{r:?}");
    let row = f.store.vault_by_id(&v.owner.vault_id()).unwrap().unwrap();
    assert_eq!(row.generation, 1);
    // The hybrid successor is accepted.
    let on = rotation(&f, &v, &FullBundle::generate_hybrid(2).unwrap());
    let r = post(&f.core, &v, "/v1/vault/rotations", &on);
    assert_eq!(r.status, 200, "{r:?}");
}

#[test]
fn the_rotation_that_makes_a_vault_hybrid_is_complete_or_refused() {
    let dir = tempfile::tempdir().unwrap();
    let f = open(dir.path());
    let v = create(&f.core);
    let t = mint(&f.core, &v, Scope::Read);
    let next = FullBundle::generate_hybrid(2).unwrap();
    let pk = f
        .store
        .vault_by_id(&v.owner.vault_id())
        .unwrap()
        .unwrap()
        .pk;
    let generation = || f.store.vault_by_pk(pk).unwrap().unwrap().generation;
    let reseal = |holder: galata_vault::proto::ids::EncKey| {
        galata_vault::proto::api::ResealedBundle::new(
            t.id(),
            seal_for_scope(&v.owner, &holder, &t.id(), Scope::Read, &next).unwrap(),
        )
    };
    let kem_pub = t.kem_pub().unwrap();
    let record = v
        .owner
        .sign_token_kem_record(&t.id(), Scope::Read.code(), &kem_pub);

    // The token has no hybrid key on record: nothing a hybrid generation
    // may hold, even with a bundle sealed to one.
    let mut batch = rotation(&f, &v, &next);
    batch.tokens = vec![reseal(kem_pub.clone().into())];
    let r = post(&f.core, &v, "/v1/vault/rotations", &batch);
    assert_eq!(code(&r), "incomplete_rotation", "{r:?}");
    // A record sent for a key the server never received.
    batch.tokens = vec![reseal(kem_pub.clone().into()).with_kem_record(Some(record))];
    let r = post(&f.core, &v, "/v1/vault/rotations", &batch);
    assert_eq!(code(&r), "invalid_request", "{r:?}");

    // The holder registers its key; the batch still needs the owner's
    // record of it, and the bundle sealed to it.
    f.store
        .set_token_kem(pk, &t.id(), &kem_pub, &KemProof::new(1, Hash32([1; 32])))
        .unwrap();
    let mut batch = rotation(&f, &v, &next);
    batch.tokens = vec![reseal(kem_pub.clone().into())];
    let r = post(&f.core, &v, "/v1/vault/rotations", &batch);
    assert_eq!(code(&r), "incomplete_rotation", "{r:?}");
    let classical_next = FullBundle::generate(2);
    batch.tokens = vec![
        galata_vault::proto::api::ResealedBundle::new(
            t.id(),
            seal_for_scope(
                &v.owner,
                &t.box_pub().into(),
                &t.id(),
                Scope::Read,
                &classical_next,
            )
            .unwrap(),
        )
        .with_kem_record(Some(record)),
    ];
    let r = post(&f.core, &v, "/v1/vault/rotations", &batch);
    assert_eq!(code(&r), "incomplete_rotation", "{r:?}");
    // A record for another key than the one on file.
    let other = TokenKeys::generate(v.owner.vault_id()).kem_pub().unwrap();
    let wrong = v
        .owner
        .sign_token_kem_record(&t.id(), Scope::Read.code(), &other);
    batch.tokens = vec![reseal(kem_pub.clone().into()).with_kem_record(Some(wrong))];
    let r = post(&f.core, &v, "/v1/vault/rotations", &batch);
    assert_eq!(code(&r), "bad_signature", "{r:?}");

    // A vault with a children record must carry it resealed.
    let blob = v.owner.seal_children(1, &ChildrenRecord::new()).unwrap();
    let body = serde_json::to_vec(&blob).unwrap();
    let r = call(
        &f.core,
        By::Owner(&v.owner),
        "PUT",
        "/v1/vault/children",
        &body,
        true,
    );
    assert_eq!(r.status, 201, "{r:?}");
    let mut batch = rotation(&f, &v, &next);
    batch.tokens = vec![reseal(kem_pub.clone().into()).with_kem_record(Some(record))];
    let r = post(&f.core, &v, "/v1/vault/rotations", &batch);
    assert_eq!(code(&r), "incomplete_rotation", "{r:?}");
    // Signed by someone else, or for the wrong version.
    let hybrid_children = |version| {
        v.owner
            .seal_children(version, &ChildrenRecord::new_hybrid())
            .unwrap()
    };
    let stranger = NodeKey::generate().owner();
    let forged = stranger
        .seal_children(2, &ChildrenRecord::new_hybrid())
        .unwrap();
    let r = post(
        &f.core,
        &v,
        "/v1/vault/rotations",
        &batch.clone().with_children(Some(forged)),
    );
    assert_eq!(code(&r), "bad_signature", "{r:?}");
    let r = post(
        &f.core,
        &v,
        "/v1/vault/rotations",
        &batch.clone().with_children(Some(hybrid_children(7))),
    );
    assert_eq!(code(&r), "version_mismatch", "{r:?}");
    assert_eq!(generation(), 1, "nothing was applied");

    let r = post(
        &f.core,
        &v,
        "/v1/vault/rotations",
        &batch.with_children(Some(hybrid_children(2))),
    );
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(generation(), 2);
    assert_eq!(f.store.children(pk).unwrap().unwrap().version, 2);
    let row = f.store.token_by_id(&t.id()).unwrap().unwrap();
    assert_eq!(row.kem_record_sig, Some(record));
}
