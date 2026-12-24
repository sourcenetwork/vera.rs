use sha2::{Digest, Sha256};

use super::reader_possession::ReaderPossessionScope;
use super::sealed::{Recipient, RegisteredKey, SealedPost};
use super::*;
use crate::acp::{AcpModule, types::PolicyRecord};
use crate::vera::VeraModule;
use crate::vera::devices::{DeviceError, DeviceSet};

const POLICY_KEY: &[u8] = b"sealed/policy_id";
const FEATURE_KEY: &[u8] = b"sealed/genesis_enabled";
const POLICY: &str = "\
name: bulletin-sealed-reader-policy
resources:
  - name: namespace
    relations:
      - name: reader
    permissions:
      - name: receive_encrypted_post
        expr: reader
";

pub(crate) fn is_sealed_reader_policy(policy: &PolicyRecord) -> bool {
    policy.metadata.owner_did == MODULE_DID && policy.policy.name == "bulletin-sealed-reader-policy"
}

fn device_set(vera: &VeraModule) -> Result<DeviceSet> {
    vera.devices().map_err(|error| match error {
        DeviceError::Corrupt(reason) => BulletinError::CorruptDeviceState(reason),
        other => BulletinError::State(other.to_string()),
    })
}

fn unauthorized(reason: &str) -> BulletinError {
    BulletinError::Unauthorized {
        reason: reason.into(),
    }
}

impl BulletinModule {
    /// Seed the sealed bulletin extension from the authenticated genesis configuration.
    pub fn seed_sealed_bulletin(&mut self) {
        self.store.put(FEATURE_KEY, vec![1]);
    }

    /// Whether this deployment opted in at genesis.
    pub fn sealed_bulletin_enabled(&self) -> bool {
        self.store.get_ref(FEATURE_KEY) == Some(&[1][..])
    }

    /// Register a namespace under the dedicated sealed-reader ACP policy.
    pub fn enable_sealed_namespace(
        &mut self,
        acp: &mut AcpModule,
        creator: &Did,
        namespace: &str,
    ) -> Result<String> {
        if !self.sealed_bulletin_enabled() {
            return Err(unauthorized("sealed bulletin is disabled at genesis"));
        }
        let namespace = self.require_namespace_owner(creator, namespace)?;
        let enabled = keys::sealed_namespace_policy_key(&namespace);
        if let Some(policy) = self.sealed_policy(&namespace)? {
            return Ok(policy);
        }
        let policy = match self.store.get_ref(POLICY_KEY) {
            Some(bytes) => std::str::from_utf8(bytes)
                .map_err(|error| BulletinError::State(error.to_string()))?
                .to_owned(),
            None => {
                let module = Did::new(MODULE_DID)
                    .map_err(|error| BulletinError::PolicyInitFailed(error.to_string()))?;
                acp.create_policy(
                    &module,
                    POLICY,
                    PolicyMarshalingType::ShortYaml,
                    Default::default(),
                )
                .map_err(|error| BulletinError::PolicyInitFailed(error.to_string()))?
                .policy
                .id
                .to_string()
            }
        };
        acp.register_sealed_namespace(&policy, namespace, creator)
            .map_err(|error| BulletinError::PolicyInitFailed(error.to_string()))?;
        self.store.put(POLICY_KEY, policy.as_bytes().to_vec());
        self.store.put(&enabled, policy.as_bytes().to_vec());
        Ok(policy)
    }

    /// Replace the key of an admitted device, or revoke its reader relation.
    /// Repeating the active binding keeps its epoch so in-flight wraps remain valid.
    ///
    /// A key needs the device's [`ReaderPossessionScope`] proof for this
    /// genesis, namespace, the device's current admission and the key; a
    /// revocation carries no proof.
    #[allow(clippy::too_many_arguments)]
    pub fn set_sealed_reader(
        &mut self,
        acp: &mut AcpModule,
        vera: &VeraModule,
        genesis_id: &[u8; 32],
        creator: &Did,
        namespace: &str,
        device: &[u8; 32],
        public_key: Option<[u8; 1216]>,
        possession: &[u8],
    ) -> Result<u64> {
        let namespace = self.require_namespace_owner(creator, namespace)?;
        let policy = self.require_sealed_policy(&namespace)?;
        let device_did = vera_crypto::actor::ed25519_did(device)
            .map_err(|_| unauthorized("invalid recipient device"))?;
        let device_did =
            Did::new(device_did).map_err(|_| unauthorized("invalid recipient device"))?;
        let actor = crate::acp::relationship_values::actor(&device_did)
            .map_err(|error| BulletinError::State(error.to_string()))?;
        let relation = Relationship::new(
            AcpObject::new("namespace", namespace.as_str()),
            "reader",
            Subject::Actor(actor),
        );
        let key = super::keys::sealed_reader_key(&namespace, device);
        let previous = self.sealed_reader(&namespace, device)?;
        let epoch = previous
            .as_ref()
            .map_or(0, |record| record.recipient.key_epoch);
        let Some(public_key) = public_key else {
            if !possession.is_empty() {
                return Err(BulletinError::Unauthorized {
                    reason: "a reader revocation carries no possession proof".into(),
                });
            }
            let mut record =
                previous.ok_or_else(|| unauthorized("recipient has no registered key"))?;
            record.revoked = true;
            let encoded =
                borsh::to_vec(&record).map_err(|error| BulletinError::State(error.to_string()))?;
            acp.direct_policy_cmd(creator, &policy, PolicyCmd::DeleteRelationship(relation))
                .map_err(|error| unauthorized(&error.to_string()))?;
            self.store.put(&key, encoded);
            return Ok(epoch);
        };
        if public_key == [0; 1216] {
            return Err(unauthorized("invalid recipient encryption key"));
        }
        let devices = device_set(vera)?;
        let admission = devices
            .get(device)
            .filter(|entry| entry.removed.is_none())
            .ok_or_else(|| unauthorized("recipient device is not admitted"))?
            .admission;
        ReaderPossessionScope::new(*genesis_id, &namespace, *device, admission, &public_key)
            .verify(possession)?;
        let same_key = previous.as_ref().is_some_and(|record| {
            !record.revoked
                && record.recipient.admission == admission
                && record.public_key == public_key
        });
        let key_epoch = if same_key {
            epoch
        } else {
            epoch
                .checked_add(1)
                .ok_or_else(|| BulletinError::State("sealed reader key epoch exhausted".into()))?
        };
        let record = RegisteredKey {
            recipient: Recipient {
                device: *device,
                admission,
                key_epoch,
                key_digest: Sha256::digest(public_key).into(),
            },
            public_key,
            revoked: false,
        };
        let encoded =
            borsh::to_vec(&record).map_err(|error| BulletinError::State(error.to_string()))?;
        acp.direct_policy_cmd(creator, &policy, PolicyCmd::SetRelationship(relation))
            .map_err(|error| unauthorized(&error.to_string()))?;
        self.store.put(&key, encoded);
        Ok(key_epoch)
    }

    /// Accept an opaque ciphertext only for recipient bindings valid at execution.
    pub fn publish_sealed_post(
        &mut self,
        acp: &AcpModule,
        vera: &VeraModule,
        block: &BlockExecCtx,
        creator: &Did,
        namespace: &str,
        payload: &[u8],
    ) -> Result<String> {
        validate_namespace(namespace)?;
        let namespace = keys::namespace_id(namespace);
        let policy = self.require_sealed_policy(&namespace)?;
        let post = SealedPost::decode(payload).map_err(|_| BulletinError::InvalidPostPayload)?;
        let header = &post.header;
        if header.namespace != namespace
            || header.publisher != crate::actor::canonical(creator).as_str()
            || header.deployment_id != block.deployment_id
            || header.genesis_id != block.genesis_id
        {
            return Err(unauthorized("sealed post context differs from the request"));
        }
        let devices = device_set(vera)?;
        for recipient in &header.recipients {
            let active = devices.get(&recipient.device).is_some_and(|entry| {
                entry.removed.is_none() && entry.admission == recipient.admission
            });
            let current = self
                .sealed_reader(&namespace, &recipient.device)?
                .is_some_and(|key| !key.revoked && key.recipient == *recipient);
            if !active || !current {
                return Err(unauthorized("recipient key binding is stale"));
            }
            let actor = vera_crypto::actor::ed25519_did(&recipient.device)
                .map_err(|_| unauthorized("invalid recipient device"))?;
            let actor = Did::new(actor).map_err(|_| unauthorized("invalid recipient device"))?;
            let request = AccessRequest {
                actor: Actor(actor),
                operations: vec![Operation {
                    object: Object {
                        resource: "namespace".into(),
                        id: namespace.clone(),
                    },
                    permission: "receive_encrypted_post".into(),
                }],
            };
            if !acp
                .query_verify_access_request(&policy, &request)
                .map_err(|error| BulletinError::State(error.to_string()))?
            {
                return Err(unauthorized(
                    "recipient lacks the encrypted reader permission",
                ));
            }
        }
        let id = self.store_authorized_post(acp, creator, &namespace, payload, &[], "")?;
        self.store
            .put(&keys::sealed_post_key(&namespace, &id), vec![1]);
        Ok(id)
    }

    fn require_namespace_owner(&self, creator: &Did, namespace: &str) -> Result<String> {
        validate_namespace(namespace)?;
        let id = keys::namespace_id(namespace);
        let record = self
            .get_namespace(&id)?
            .ok_or_else(|| BulletinError::NamespaceNotFound {
                namespace: id.clone(),
            })?;
        if record.owner_did != crate::actor::canonical(creator).as_str() {
            return Err(unauthorized(
                "sealed reader management requires the namespace owner",
            ));
        }
        Ok(id)
    }

    pub(super) fn sealed_policy(&self, namespace: &str) -> Result<Option<String>> {
        self.store
            .get_ref(&keys::sealed_namespace_policy_key(namespace))
            .map(|bytes| {
                std::str::from_utf8(bytes)
                    .map(str::to_owned)
                    .map_err(|error| BulletinError::State(error.to_string()))
            })
            .transpose()
    }

    fn require_sealed_policy(&self, namespace: &str) -> Result<String> {
        self.sealed_policy(namespace)?
            .ok_or_else(|| unauthorized("sealed posts are not enabled"))
    }

    fn sealed_reader(&self, namespace: &str, device: &[u8; 32]) -> Result<Option<RegisteredKey>> {
        self.get_record(
            &keys::sealed_reader_key(namespace, device),
            |record: &RegisteredKey| keys::sealed_reader_key(namespace, &record.recipient.device),
        )
        .map_err(|error| BulletinError::CorruptSealedReaderState(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bulletin::sealed::{Header, KeyWrap};
    use ed25519_dalek::SigningKey;

    #[test]
    fn restored_reader_records_match_their_storage_device() {
        use crate::kv_store::InMemoryKvStore;

        let namespace = "bulletin/team/a";
        let device = [1; 32];
        let public_key = [3; 1216];
        let reader = RegisteredKey {
            recipient: Recipient {
                device,
                admission: 1,
                key_epoch: 1,
                key_digest: Sha256::digest(public_key).into(),
            },
            public_key,
            revoked: false,
        };
        let restored = |key_device, value| {
            BulletinModule::from_store(InMemoryKvStore::from_pairs(vec![(
                keys::sealed_reader_key(namespace, &key_device),
                value,
            )]))
        };
        let encoded = borsh::to_vec(&reader).unwrap();
        let valid = restored(device, encoded.clone());
        assert_eq!(
            valid.sealed_reader(namespace, &device).unwrap(),
            Some(reader)
        );
        valid.validate_storage_keys().unwrap();

        for (device, value) in [([2; 32], encoded), (device, vec![255])] {
            let corrupt = restored(device, value);
            assert!(matches!(
                corrupt.sealed_reader(namespace, &device),
                Err(BulletinError::CorruptSealedReaderState(_))
            ));
            assert!(matches!(
                corrupt.validate_storage_keys(),
                Err(BulletinError::CorruptSealedReaderState(_))
            ));
        }
    }

    fn signing_key(device: &[u8; 32]) -> SigningKey {
        (1..=8)
            .map(|seed| SigningKey::from_bytes(&[seed; 32]))
            .find(|key| key.verifying_key().to_bytes() == *device)
            .expect("a test device")
    }

    fn proof(
        vera: &VeraModule,
        genesis_id: &[u8; 32],
        namespace: &str,
        device: &[u8; 32],
        public_key: &[u8; 1216],
    ) -> Vec<u8> {
        let admission = vera.devices().unwrap().get(device).unwrap().admission;
        ReaderPossessionScope::new(*genesis_id, namespace, *device, admission, public_key)
            .sign(&signing_key(device))
            .unwrap()
            .to_vec()
    }

    #[test]
    fn only_bulletin_registers_objects_in_its_sealed_reader_policy() {
        use crate::acp::{error::AcpError, types::RegistrationProof};

        let mut bulletin = BulletinModule::new();
        bulletin.seed_sealed_bulletin();
        let mut acp = AcpModule::new();
        let owner = Did::new("did:key:owner").unwrap();
        let other = Did::new("did:key:other").unwrap();
        let block = BlockExecCtx::default();
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: owner.to_string(),
        };
        for namespace in ["first", "second"] {
            bulletin
                .register_namespace(&mut acp, &block, &tx, &owner, namespace)
                .unwrap();
        }
        let policy = bulletin
            .enable_sealed_namespace(&mut acp, &owner, "first")
            .unwrap();
        let object = Object {
            resource: "namespace".into(),
            id: keys::namespace_id("second"),
        };
        for command in [
            PolicyCmd::RegisterObject(object.clone()),
            PolicyCmd::RegisterObjectWithRelationships {
                object: object.clone(),
                relationships: Vec::new(),
            },
            PolicyCmd::RegisterUnderParent {
                object: object.clone(),
                parent: object.clone(),
            },
            PolicyCmd::CommitRegistrations {
                commitment: vec![0; 32],
            },
            PolicyCmd::RevealRegistration {
                registrations_commitment_id: 1,
                proof: RegistrationProof {
                    object,
                    merkle_proof: Vec::new(),
                    leaf_count: 1,
                    leaf_index: 0,
                },
            },
        ] {
            assert!(matches!(
                acp.direct_policy_cmd(&other, &policy, command),
                Err(AcpError::Unauthorized { .. })
            ));
        }
        assert_eq!(
            bulletin
                .enable_sealed_namespace(&mut acp, &owner, "second")
                .unwrap(),
            policy,
        );
    }

    #[test]
    fn sealed_publication_checks_recipient_state_and_marks_only_accepted_posts() {
        let mut bulletin = BulletinModule::new();
        bulletin.seed_sealed_bulletin();
        let mut acp = AcpModule::new();
        let mut vera = VeraModule::new();
        let first = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        let second = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        vera.seed_devices([first, second]).unwrap();
        let owner = Did::new("did:key:owner").unwrap();
        let block = BlockExecCtx {
            deployment_id: 9,
            genesis_id: [1; 32],
            ..Default::default()
        };
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: owner.to_string(),
        };
        let namespace = bulletin
            .register_namespace(&mut acp, &block, &tx, &owner, "team")
            .unwrap();
        bulletin
            .enable_sealed_namespace(&mut acp, &owner, &namespace.id)
            .unwrap();
        for device in [first, second] {
            assert_eq!(
                bulletin
                    .set_sealed_reader(
                        &mut acp,
                        &vera,
                        &block.genesis_id,
                        &owner,
                        &namespace.id,
                        &device,
                        Some([4; 1216]),
                        &proof(&vera, &block.genesis_id, &namespace.id, &device, &[4; 1216])
                    )
                    .unwrap(),
                1
            );
        }
        let mut recipients: Vec<_> = [first, second]
            .iter()
            .map(|device| {
                bulletin
                    .sealed_reader(&namespace.id, device)
                    .unwrap()
                    .unwrap()
                    .recipient
            })
            .collect();
        recipients.sort_unstable();
        let mut envelope = SealedPost {
            header: Header {
                deployment_id: block.deployment_id,
                genesis_id: block.genesis_id,
                namespace: namespace.id.clone(),
                publisher: owner.to_string(),
                envelope_id: [1; 32],
                nonce: [2; 12],
                key_commitment: [2; 32],
                recipients,
            },
            wraps: vec![
                KeyWrap {
                    encapsulated: [3; 1120],
                    ciphertext: [4; 48]
                };
                2
            ],
            ciphertext: vec![5; 20],
        };
        let accepted = envelope.encode().unwrap();
        assert_eq!(
            bulletin
                .set_sealed_reader(
                    &mut acp,
                    &vera,
                    &block.genesis_id,
                    &owner,
                    &namespace.id,
                    &first,
                    Some([4; 1216]),
                    &proof(&vera, &block.genesis_id, &namespace.id, &first, &[4; 1216])
                )
                .unwrap(),
            1
        );
        let id = bulletin
            .publish_sealed_post(&acp, &vera, &block, &owner, &namespace.id, &accepted)
            .unwrap();
        assert_eq!(
            bulletin
                .store
                .get_ref(&keys::sealed_post_key(&namespace.id, &id)),
            Some(&[1][..])
        );

        envelope.header.envelope_id = [2; 32];
        let reserved = envelope.encode().unwrap();
        assert!(matches!(
            bulletin.create_post(&acp, &tx, &owner, &namespace.id, &reserved, &[], ""),
            Err(BulletinError::SealedPayloadRequiresSealedPublish)
        ));
        let ordinary = bulletin
            .create_post(&acp, &tx, &owner, &namespace.id, b"ordinary", &[], "")
            .unwrap();
        assert!(
            bulletin
                .store
                .get_ref(&keys::sealed_post_key(&namespace.id, &ordinary))
                .is_none()
        );

        envelope.header.envelope_id = [3; 32];
        let stale = envelope.encode().unwrap();
        bulletin
            .set_sealed_reader(
                &mut acp,
                &vera,
                &block.genesis_id,
                &owner,
                &namespace.id,
                &first,
                None,
                &[],
            )
            .unwrap();
        assert!(matches!(
            bulletin.publish_sealed_post(&acp, &vera, &block, &owner, &namespace.id, &stale),
            Err(BulletinError::Unauthorized { .. })
        ));
        assert_eq!(
            bulletin
                .set_sealed_reader(
                    &mut acp,
                    &vera,
                    &block.genesis_id,
                    &owner,
                    &namespace.id,
                    &first,
                    Some([6; 1216]),
                    &proof(&vera, &block.genesis_id, &namespace.id, &first, &[6; 1216])
                )
                .unwrap(),
            2
        );
        assert!(matches!(
            bulletin.publish_sealed_post(&acp, &vera, &block, &owner, &namespace.id, &stale),
            Err(BulletinError::Unauthorized { .. })
        ));
        let stale_id = keys::generate_post_id(&namespace.id, &stale);
        assert!(
            bulletin
                .get_post(&namespace.id, &stale_id)
                .unwrap()
                .is_none()
        );
        assert!(
            bulletin
                .store
                .get_ref(&keys::sealed_post_key(&namespace.id, &stale_id))
                .is_none()
        );
    }

    #[test]
    fn a_publication_for_another_context_or_admission_is_refused() {
        let mut bulletin = BulletinModule::new();
        bulletin.seed_sealed_bulletin();
        let mut acp = AcpModule::new();
        let mut vera = VeraModule::new();
        let device = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        vera.seed_devices([device]).unwrap();
        let owner = Did::new("did:key:owner").unwrap();
        let other = Did::new("did:key:other").unwrap();
        let block = BlockExecCtx {
            deployment_id: 9,
            genesis_id: [1; 32],
            ..Default::default()
        };
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: owner.to_string(),
        };
        let namespace = bulletin
            .register_namespace(&mut acp, &block, &tx, &owner, "team")
            .unwrap();
        bulletin
            .register_namespace(&mut acp, &block, &tx, &owner, "elsewhere")
            .unwrap();
        bulletin
            .enable_sealed_namespace(&mut acp, &owner, &namespace.id)
            .unwrap();

        // Only the namespace owner binds a reader key.
        assert!(matches!(
            bulletin.set_sealed_reader(
                &mut acp,
                &vera,
                &block.genesis_id,
                &other,
                &namespace.id,
                &device,
                Some([4; 1216]),
                &proof(&vera, &block.genesis_id, &namespace.id, &device, &[4; 1216])
            ),
            Err(BulletinError::Unauthorized { .. })
        ));
        bulletin
            .set_sealed_reader(
                &mut acp,
                &vera,
                &block.genesis_id,
                &owner,
                &namespace.id,
                &device,
                Some([4; 1216]),
                &proof(&vera, &block.genesis_id, &namespace.id, &device, &[4; 1216]),
            )
            .unwrap();
        let recipient = bulletin
            .sealed_reader(&namespace.id, &device)
            .unwrap()
            .unwrap()
            .recipient;
        let envelope = SealedPost {
            header: Header {
                deployment_id: block.deployment_id,
                genesis_id: block.genesis_id,
                namespace: namespace.id.clone(),
                publisher: owner.to_string(),
                envelope_id: [1; 32],
                nonce: [2; 12],
                key_commitment: [2; 32],
                recipients: vec![recipient],
            },
            wraps: vec![KeyWrap {
                encapsulated: [3; 1120],
                ciphertext: [4; 48],
            }],
            ciphertext: vec![5; 20],
        };
        let altered: [fn(&mut Header); 5] = [
            |header| header.publisher = "did:key:other".into(),
            |header| header.deployment_id += 1,
            |header| header.genesis_id = [2; 32],
            |header| header.namespace = keys::namespace_id("elsewhere"),
            |header| header.recipients[0].admission += 1,
        ];
        for alter in altered {
            let mut refused = envelope.clone();
            alter(&mut refused.header);
            let payload = refused.encode().unwrap();
            assert!(matches!(
                bulletin.publish_sealed_post(&acp, &vera, &block, &owner, &namespace.id, &payload),
                Err(BulletinError::Unauthorized { .. })
            ));
            let id = keys::generate_post_id(&namespace.id, &payload);
            assert!(bulletin.get_post(&namespace.id, &id).unwrap().is_none());
        }
        // The same envelope submitted by another signer names another publisher.
        let payload = envelope.encode().unwrap();
        assert!(matches!(
            bulletin.publish_sealed_post(&acp, &vera, &block, &other, &namespace.id, &payload),
            Err(BulletinError::Unauthorized { .. })
        ));
        bulletin
            .publish_sealed_post(&acp, &vera, &block, &owner, &namespace.id, &payload)
            .unwrap();
    }

    #[test]
    fn a_reader_key_needs_the_devices_proof_for_this_genesis_namespace_admission_and_key() {
        use crate::bulletin::reader_possession::ReaderPossessionError;

        let mut bulletin = BulletinModule::new();
        bulletin.seed_sealed_bulletin();
        let mut acp = AcpModule::new();
        let mut vera = VeraModule::new();
        let device = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        let other = SigningKey::from_bytes(&[3; 32]);
        vera.seed_devices([device, other.verifying_key().to_bytes()])
            .unwrap();
        let owner = Did::new("did:key:owner").unwrap();
        let block = BlockExecCtx {
            deployment_id: 9,
            genesis_id: [1; 32],
            ..Default::default()
        };
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: owner.to_string(),
        };
        let namespace = bulletin
            .register_namespace(&mut acp, &block, &tx, &owner, "team")
            .unwrap();
        bulletin
            .enable_sealed_namespace(&mut acp, &owner, &namespace.id)
            .unwrap();
        let key = [4; 1216];
        let admission = vera.devices().unwrap().get(&device).unwrap().admission;
        let scope =
            ReaderPossessionScope::new(block.genesis_id, &namespace.id, device, admission, &key);
        let signed = |scope: &ReaderPossessionScope, signer: &SigningKey| {
            ed25519_dalek::Signer::sign(signer, &scope.message())
                .to_bytes()
                .to_vec()
        };
        let device_key = signing_key(&device);
        let mut refused: Vec<(Vec<u8>, ReaderPossessionError)> = vec![
            (Vec::new(), ReaderPossessionError::Length(0)),
            (vec![7; 63], ReaderPossessionError::Length(63)),
            // The owner, or another device, signs in the device's place.
            (signed(&scope, &other), ReaderPossessionError::Signature),
        ];
        let altered: [fn(&mut ReaderPossessionScope); 4] = [
            |scope| scope.genesis_id = [2; 32],
            |scope| scope.namespace = keys::namespace_id("elsewhere"),
            |scope| scope.admission += 1,
            |scope| scope.key_digest = Sha256::digest([5; 1216]).into(),
        ];
        for alter in altered {
            let mut other_scope = scope.clone();
            alter(&mut other_scope);
            refused.push((
                signed(&other_scope, &device_key),
                ReaderPossessionError::Signature,
            ));
        }
        let mut tampered = scope.sign(&device_key).unwrap();
        tampered[10] ^= 1;
        refused.push((tampered.to_vec(), ReaderPossessionError::Signature));
        for (proof, expected) in refused {
            match bulletin.set_sealed_reader(
                &mut acp,
                &vera,
                &block.genesis_id,
                &owner,
                &namespace.id,
                &device,
                Some(key),
                &proof,
            ) {
                Err(BulletinError::ReaderPossession(error)) => assert_eq!(error, expected),
                other => panic!("expected a possession refusal, got {other:?}"),
            }
            assert!(
                bulletin
                    .sealed_reader(&namespace.id, &device)
                    .unwrap()
                    .is_none()
            );
        }
        // The same proof verifies under the genesis it names only.
        assert!(matches!(
            bulletin.set_sealed_reader(
                &mut acp,
                &vera,
                &[2; 32],
                &owner,
                &namespace.id,
                &device,
                Some(key),
                &scope.sign(&device_key).unwrap(),
            ),
            Err(BulletinError::ReaderPossession(
                ReaderPossessionError::Signature
            ))
        ));
        assert_eq!(
            bulletin
                .set_sealed_reader(
                    &mut acp,
                    &vera,
                    &block.genesis_id,
                    &owner,
                    &namespace.id,
                    &device,
                    Some(key),
                    &scope.sign(&device_key).unwrap(),
                )
                .unwrap(),
            1
        );
        // A revocation carries no proof.
        assert!(matches!(
            bulletin.set_sealed_reader(
                &mut acp,
                &vera,
                &block.genesis_id,
                &owner,
                &namespace.id,
                &device,
                None,
                &scope.sign(&device_key).unwrap(),
            ),
            Err(BulletinError::Unauthorized { .. })
        ));
    }
}
