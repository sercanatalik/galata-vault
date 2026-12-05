//! A node's owner keys: Ed25519 for signing requests, descriptors, bundles
//! and the children record; X25519 for opening the owner bundle, sealed child
//! keys and the children record of a classical vault, and a hybrid
//! ML-KEM-768 + X25519 key for the same in a hybrid one.

use crate::proto::api::{
    OWNER_SCOPE_CODE, OWNER_TOKEN_ID, bundle_signing_input, token_kem_record_signing_input,
    token_record_signing_input, verify_token_kem_record, verify_token_record,
};
use crate::proto::children::{ChildrenBlob, ChildrenRecord, children_signing_input};
use crate::proto::descriptor::{Descriptor, SignedDescriptor};
use crate::proto::frame::label;
use crate::proto::ids::{B64, EncKey, KemPub, Key32, Sig64, TokenId, VaultId};
use crate::proto::integrity::IntegrityError;
use crate::proto::sig::{SigActor, SigParams, SignedRequest, signing_input};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

use crate::keys::KeyError;
use crate::keys::bundle::{Binding, FullBundle, Opener, open_bundle, open_child_key, seal_bytes};
use crate::keys::kdf::{derive32, info};
use crate::keys::kem::KemSecret;
use crate::keys::node::NodeKey;
use crate::keys::random::random_bytes;

pub struct OwnerKeys {
    signing: SigningKey,
    boxing: crypto_box::SecretKey,
    kem: KemSecret,
    sign_pub: Key32,
    box_pub: Key32,
    vault_id: VaultId,
}

impl std::fmt::Debug for OwnerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerKeys")
            .field("vault_id", &self.vault_id)
            .finish_non_exhaustive()
    }
}

impl OwnerKeys {
    pub(crate) fn from_node(node: &NodeKey) -> OwnerKeys {
        let sign_seed = derive32(node.as_bytes(), &info(label::OWNER_SIGN, &[]));
        let signing = SigningKey::from_bytes(&sign_seed);
        let box_secret = derive32(node.as_bytes(), &info(label::OWNER_BOX, &[]));
        let boxing = crypto_box::SecretKey::from_bytes(*box_secret);
        let kem = KemSecret::from_bytes(derive32(node.as_bytes(), &info(label::OWNER_KEM, &[])));
        let sign_pub = Key32(signing.verifying_key().to_bytes());
        let box_pub = Key32(*boxing.public_key().as_bytes());
        OwnerKeys {
            kem,
            vault_id: VaultId::from_owner_sign_pub(&sign_pub),
            signing,
            boxing,
            sign_pub,
            box_pub,
        }
    }

    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn sign_pub(&self) -> Key32 {
        self.sign_pub
    }

    pub fn box_pub(&self) -> Key32 {
        self.box_pub
    }

    /// The owner's hybrid public key: what its bundle, child keys and
    /// children record are sealed to in a hybrid vault.
    pub fn kem_pub(&self) -> Result<KemPub, KeyError> {
        self.kem.public()
    }

    /// The key this owner's own material is sealed to in a vault of this
    /// kind.
    pub fn seal_key(&self, hybrid: bool) -> Result<EncKey, KeyError> {
        Ok(if hybrid {
            EncKey::Hybrid(self.kem_pub()?)
        } else {
            EncKey::X25519(self.box_pub)
        })
    }

    fn opener(&self, hybrid: bool) -> Opener<'_> {
        if hybrid {
            Opener::Kem(&self.kem)
        } else {
            Opener::Box(&self.boxing)
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Sig64 {
        Sig64(self.signing.sign(message).to_bytes())
    }

    /// Sign a request with a fresh random nonce. The caller puts
    /// `to_header_value()` in `Authorization`.
    pub fn sign_request(&self, request: &SignedRequest<'_>, ts: i64) -> SigParams {
        let nonce = *random_bytes::<16>();
        let input = signing_input(&SigActor::Owner, &self.vault_id, ts, &nonce, request);
        SigParams {
            actor: SigActor::Owner,
            vault_id: self.vault_id,
            ts,
            nonce,
            sig: self.sign(&input).0,
        }
    }

    /// Sign a generation descriptor. It must name this vault.
    pub fn sign_descriptor(&self, descriptor: &Descriptor) -> SignedDescriptor {
        assert_eq!(
            descriptor.vault_id, self.vault_id,
            "an owner signs only its own vault's descriptors"
        );
        SignedDescriptor::new(descriptor, self.sign(&descriptor.signing_input()))
    }

    /// Sign a sealed bundle's binding.
    pub fn sign_bundle(
        &self,
        token_id: &TokenId,
        scope_code: u8,
        generation: u32,
        sealed: &[u8],
    ) -> Sig64 {
        self.sign(&bundle_signing_input(
            &self.vault_id,
            token_id,
            scope_code,
            generation,
            sealed,
        ))
    }

    /// Sign a token's record: its scope and the key its bundle is sealed to.
    pub fn sign_token_record(&self, token_id: &TokenId, scope_code: u8, box_pub: &Key32) -> Sig64 {
        self.sign(&token_record_signing_input(
            &self.vault_id,
            token_id,
            scope_code,
            box_pub,
        ))
    }

    /// Check a token record this owner is said to have signed.
    pub fn verify_token_record(
        &self,
        token_id: &TokenId,
        scope_code: u8,
        box_pub: &Key32,
        sig: &Sig64,
    ) -> Result<(), IntegrityError> {
        verify_token_record(
            &self.sign_pub(),
            &self.vault_id,
            token_id,
            scope_code,
            box_pub,
            sig,
        )
    }

    /// Sign a token's hybrid key record: its scope and the hybrid key its
    /// bundle is sealed to.
    pub fn sign_token_kem_record(
        &self,
        token_id: &TokenId,
        scope_code: u8,
        kem_pub: &KemPub,
    ) -> Sig64 {
        self.sign(&token_kem_record_signing_input(
            &self.vault_id,
            token_id,
            scope_code,
            kem_pub,
        ))
    }

    /// Check a hybrid key record this owner is said to have signed.
    pub fn verify_token_kem_record(
        &self,
        token_id: &TokenId,
        scope_code: u8,
        kem_pub: &KemPub,
        sig: &Sig64,
    ) -> Result<(), IntegrityError> {
        verify_token_kem_record(
            &self.sign_pub(),
            &self.vault_id,
            token_id,
            scope_code,
            kem_pub,
            sig,
        )
    }

    /// Open this vault's owner bundle for `generation`: the signature first,
    /// then the seal, then the binding. `hybrid` is the generation's kind,
    /// from its verified descriptor.
    pub fn open_own_bundle(
        &self,
        signed: &crate::proto::api::SignedBundle,
        generation: u32,
        hybrid: bool,
    ) -> Result<FullBundle, KeyError> {
        signed.verify(
            &self.sign_pub,
            &self.vault_id,
            &OWNER_TOKEN_ID,
            OWNER_SCOPE_CODE,
            generation,
        )?;
        open_bundle(
            self.opener(hybrid),
            &signed.sealed.0,
            &Binding {
                vault_id: self.vault_id,
                token_id: OWNER_TOKEN_ID,
                generation,
            },
        )?
        .into_full()
    }

    /// Open a child key sealed to this owner by a re-root. `hybrid` is the
    /// kind of the children record that carried it.
    pub fn open_child_key(&self, sealed: &[u8], hybrid: bool) -> Result<NodeKey, KeyError> {
        open_child_key(self.opener(hybrid), sealed, &self.vault_id)
    }

    /// Seal and sign the children record at `version`. The record's own
    /// version says which key it is sealed to: the box key for a classical
    /// record, the hybrid key for a hybrid one.
    pub fn seal_children(
        &self,
        version: u64,
        record: &ChildrenRecord,
    ) -> Result<ChildrenBlob, KeyError> {
        let plain = Zeroizing::new(record.to_bytes().map_err(KeyError::Children)?);
        let ct = seal_bytes(&self.seal_key(record.is_hybrid())?, &plain)?;
        let sig = self.sign(&children_signing_input(&self.vault_id, version, &ct));
        Ok(ChildrenBlob::new(version, B64(ct), sig))
    }

    /// Verify the children record's signature, then open and parse it.
    ///
    /// `hybrid` is the vault's kind, from its verified descriptor. A hybrid
    /// vault's record opens only with the hybrid key and must say it is
    /// hybrid; a classical record in a hybrid vault is refused.
    pub fn open_children(
        &self,
        blob: &ChildrenBlob,
        hybrid: bool,
    ) -> Result<ChildrenRecord, KeyError> {
        blob.verify(&self.vault_id, &self.sign_pub)?;
        let plain = self.opener(hybrid).open(&blob.ct.0)?;
        let record = ChildrenRecord::parse(&plain).map_err(KeyError::Children)?;
        if record.is_hybrid() != hybrid {
            return Err(KeyError::Children(
                crate::proto::children::ChildrenError::Version(record.v),
            ));
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::children::{ChildEntry, ChildMode};
    use crate::proto::ids::Hash32;
    use crate::proto::path::Segment;

    #[test]
    fn vault_id_is_the_hash_of_the_signing_key() {
        let owner = NodeKey::generate().owner();
        assert_eq!(
            owner.vault_id(),
            VaultId::from_owner_sign_pub(&owner.sign_pub())
        );
    }

    #[test]
    fn owner_keys_are_deterministic_per_node() {
        let node = NodeKey::generate();
        let (a, b) = (node.owner(), node.owner());
        assert_eq!(a.sign_pub(), b.sign_pub());
        assert_eq!(a.box_pub(), b.box_pub());
        assert_ne!(a.sign_pub(), NodeKey::generate().owner().sign_pub());
    }

    #[test]
    fn request_signatures_verify_against_the_canonical_input() {
        let owner = NodeKey::generate().owner();
        let req = SignedRequest {
            if_match: Some("3"),
            ..SignedRequest::new("PUT", "/v1/secrets/ab", b"{}")
        };
        let params = owner.sign_request(&req, 1_757_500_000);
        assert_eq!(params.actor, SigActor::Owner);
        let sig = Sig64(params.sig);
        assert!(
            crate::proto::integrity::verify_ed25519(
                &owner.sign_pub(),
                &params.signing_input(&req),
                &sig,
                "request"
            )
            .is_ok()
        );
        let tampered = SignedRequest {
            if_match: Some("4"),
            ..req
        };
        assert!(
            crate::proto::integrity::verify_ed25519(
                &owner.sign_pub(),
                &params.signing_input(&tampered),
                &sig,
                "request"
            )
            .is_err()
        );
        // Two signatures of the same request carry different nonces.
        assert_ne!(owner.sign_request(&req, 1_757_500_000).nonce, params.nonce);
    }

    #[test]
    fn descriptors_verify_for_the_pinned_vault_only() {
        let owner = NodeKey::generate().owner();
        let d = FullBundle::generate(1).descriptor(owner.vault_id(), Hash32([0; 32]), 5);
        let signed = owner.sign_descriptor(&d);
        assert_eq!(
            signed
                .verify_for(&owner.vault_id(), &owner.sign_pub())
                .unwrap(),
            d
        );
        // Another owner's key does not hash to this vault id.
        let other = NodeKey::generate().owner();
        assert!(
            signed
                .verify_for(&owner.vault_id(), &other.sign_pub())
                .is_err()
        );
        // A descriptor for another vault, re-signed by that vault's owner, is
        // refused for this vault.
        let theirs = other.sign_descriptor(&FullBundle::generate(1).descriptor(
            other.vault_id(),
            Hash32([0; 32]),
            5,
        ));
        assert!(
            theirs
                .verify_for(&owner.vault_id(), &other.sign_pub())
                .is_err()
        );
    }

    #[test]
    fn the_children_record_is_sealed_signed_and_versioned() {
        let owner = NodeKey::generate().owner();
        let mut record = ChildrenRecord::new();
        record
            .insert(ChildEntry::new(
                Segment::new("prod").unwrap(),
                1,
                ChildMode::Derived,
            ))
            .unwrap();
        let blob = owner.seal_children(4, &record).unwrap();
        assert_eq!(owner.open_children(&blob, false).unwrap(), record);
        // A forged version, or a record signed by anyone else, is refused.
        let mut bumped = blob.clone();
        bumped.version = 5;
        assert!(owner.open_children(&bumped, false).is_err());
        let forger = NodeKey::generate().owner();
        let forged = ChildrenBlob::new(
            blob.version,
            blob.ct.clone(),
            forger.seal_children(4, &record).unwrap().sig,
        );
        assert!(owner.open_children(&forged, false).is_err());
    }
}
