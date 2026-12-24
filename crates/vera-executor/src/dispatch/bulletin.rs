//! Bulletin precompile dispatch — ABI decode/encode for all IBulletin selectors.

use alloy_primitives::B256;
use alloy_sol_types::SolCall;
use vera_modules::acp::AcpModule;
use vera_modules::bulletin::BulletinModule;
use vera_modules::bulletin::abi::IBulletin;
use vera_modules::bulletin::error::BulletinError;
use vera_modules::types::{BlockExecCtx, TxExecCtx};
use vera_modules::vera::VeraModule;

use super::{
    BULLETIN_ADDRESS, DispatchReturn, decode_error, did_from_signer, err_dispatch, event_log,
    json_bytes, ok_dispatch, oog_dispatch,
};

/// Flat gas cost for read operations (real metering is Phase 10).
const READ_GAS: u64 = 1000;
/// Flat gas cost for write operations (real metering is Phase 10).
const WRITE_GAS: u64 = 5000;

/// Dispatch an ABI-encoded call to the Bulletin module by selector.
pub(super) fn dispatch(
    module: &mut BulletinModule,
    acp: &mut AcpModule,
    vera: &VeraModule,
    block_ctx: &BlockExecCtx,
    tx_ctx: &TxExecCtx,
    input: &[u8],
    gas_limit: u64,
) -> DispatchReturn {
    if input.len() < 4 {
        return Ok(super::short_input());
    }
    let selector: [u8; 4] = input[..4].try_into().expect("checked length above");

    match selector {
        IBulletin::enableSealedNamespaceCall::SELECTOR if module.sealed_bulletin_enabled() => {
            if gas_limit < WRITE_GAS {
                return Ok(oog_dispatch());
            }
            let call =
                IBulletin::enableSealedNamespaceCall::abi_decode(input).map_err(decode_error)?;
            let creator = did_from_signer(&tx_ctx.signer)?;
            match module.enable_sealed_namespace(acp, &creator, &call.namespace) {
                Ok(policy) => Ok(ok_dispatch(
                    WRITE_GAS,
                    IBulletin::enableSealedNamespaceCall::abi_encode_returns(&policy),
                    vec![],
                )),
                Err(error) => Ok(err_dispatch(error)),
            }
        }
        IBulletin::setSealedReaderCall::SELECTOR if module.sealed_bulletin_enabled() => {
            if gas_limit < WRITE_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::setSealedReaderCall::abi_decode(input).map_err(decode_error)?;
            let creator = did_from_signer(&tx_ctx.signer)?;
            let public_key = if call.publicKey.is_empty() {
                None
            } else {
                let Ok(key) = call.publicKey.as_ref().try_into() else {
                    return Err(super::ModuleError::invalid(
                        "invalid recipient encryption key length",
                    ));
                };
                Some(key)
            };
            match module.set_sealed_reader(
                acp,
                vera,
                &block_ctx.genesis_id,
                &creator,
                &call.namespace,
                &call.device.0,
                public_key,
                &call.possession,
            ) {
                Ok(epoch) => Ok(ok_dispatch(
                    WRITE_GAS,
                    IBulletin::setSealedReaderCall::abi_encode_returns(&epoch),
                    vec![],
                )),
                Err(error) => sealed_error(error),
            }
        }
        IBulletin::publishSealedPostCall::SELECTOR if module.sealed_bulletin_enabled() => {
            if gas_limit < WRITE_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::publishSealedPostCall::abi_decode(input).map_err(decode_error)?;
            let creator = did_from_signer(&tx_ctx.signer)?;
            let id = match module.publish_sealed_post(
                acp,
                vera,
                block_ctx,
                &creator,
                &call.namespace,
                &call.payload,
            ) {
                Ok(id) => id,
                Err(error) => return sealed_error(error),
            };
            let post_id = match id.parse::<B256>() {
                Ok(id) => id,
                Err(error) => {
                    return Ok(err_dispatch(super::Stated(
                        vera_domain::RefusalKind::StateError,
                        error,
                    )));
                }
            };
            let event = IBulletin::PostCreated {
                namespace: namespace_topic(&call.namespace),
                postId: post_id,
                artifact: String::new(),
            };
            Ok(ok_dispatch(
                WRITE_GAS,
                IBulletin::publishSealedPostCall::abi_encode_returns(&post_id),
                vec![event_log(BULLETIN_ADDRESS, &event)],
            ))
        }
        // ── Write methods ────────────────────────────────────────────
        IBulletin::registerNamespaceCall::SELECTOR => {
            if gas_limit < WRITE_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::registerNamespaceCall::abi_decode(input).map_err(decode_error)?;
            let creator = did_from_signer(&tx_ctx.signer)?;

            let ns = match module.register_namespace(
                acp,
                block_ctx,
                tx_ctx,
                &creator,
                &call.namespace,
            ) {
                Ok(r) => r,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let event = IBulletin::NamespaceCreated {
                namespace: alloy_primitives::keccak256(ns.id.as_bytes()),
                owner: tx_ctx.signer.clone(),
            };
            let ret = IBulletin::registerNamespaceCall::abi_encode_returns(&json_bytes(&ns));
            Ok(ok_dispatch(
                WRITE_GAS,
                ret,
                vec![event_log(BULLETIN_ADDRESS, &event)],
            ))
        }

        IBulletin::createPostCall::SELECTOR => {
            if gas_limit < WRITE_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::createPostCall::abi_decode(input).map_err(decode_error)?;
            let creator = did_from_signer(&tx_ctx.signer)?;

            let post_id = match module.create_post(
                acp,
                tx_ctx,
                &creator,
                &call.namespace,
                &call.payload,
                &call.proof,
                &call.artifact,
            ) {
                Ok(id) => id,
                Err(e) => return Ok(err_dispatch(e)),
            };
            let post_id = match post_id.parse::<B256>() {
                Ok(id) => id,
                Err(e) => {
                    return Ok(err_dispatch(super::Stated(
                        vera_domain::RefusalKind::StateError,
                        e,
                    )));
                }
            };

            let event = IBulletin::PostCreated {
                namespace: namespace_topic(&call.namespace),
                postId: post_id,
                artifact: call.artifact,
            };
            let ret = IBulletin::createPostCall::abi_encode_returns(&post_id);
            Ok(ok_dispatch(
                WRITE_GAS,
                ret,
                vec![event_log(BULLETIN_ADDRESS, &event)],
            ))
        }

        IBulletin::addCollaboratorCall::SELECTOR => {
            if gas_limit < WRITE_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::addCollaboratorCall::abi_decode(input).map_err(decode_error)?;
            let creator = did_from_signer(&tx_ctx.signer)?;

            let collaborator_did = match module.add_collaborator(
                acp,
                tx_ctx,
                &creator,
                &call.namespace,
                &call.collaboratorDid,
            ) {
                Ok(r) => r,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let event = IBulletin::CollaboratorAdded {
                namespace: namespace_topic(&call.namespace),
                collaborator: collaborator_did.clone(),
            };
            let ret = IBulletin::addCollaboratorCall::abi_encode_returns(&collaborator_did);
            Ok(ok_dispatch(
                WRITE_GAS,
                ret,
                vec![event_log(BULLETIN_ADDRESS, &event)],
            ))
        }

        IBulletin::removeCollaboratorCall::SELECTOR => {
            if gas_limit < WRITE_GAS {
                return Ok(oog_dispatch());
            }
            let call =
                IBulletin::removeCollaboratorCall::abi_decode(input).map_err(decode_error)?;
            let creator = did_from_signer(&tx_ctx.signer)?;

            let collaborator_did = match module.remove_collaborator(
                acp,
                tx_ctx,
                &creator,
                &call.namespace,
                &call.collaboratorDid,
            ) {
                Ok(r) => r,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let event = IBulletin::CollaboratorRemoved {
                namespace: namespace_topic(&call.namespace),
                collaborator: collaborator_did.clone(),
            };
            let ret = IBulletin::removeCollaboratorCall::abi_encode_returns(&collaborator_did);
            Ok(ok_dispatch(
                WRITE_GAS,
                ret,
                vec![event_log(BULLETIN_ADDRESS, &event)],
            ))
        }

        // ── Read methods ─────────────────────────────────────────────
        IBulletin::getPostCall::SELECTOR => {
            if gas_limit < READ_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::getPostCall::abi_decode(input).map_err(decode_error)?;

            let post = match module.query_post(&call.namespace, &call.postId) {
                Ok(p) => p,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let ret = IBulletin::getPostCall::abi_encode_returns(&json_bytes(&post));
            Ok(ok_dispatch(READ_GAS, ret, vec![]))
        }

        IBulletin::getNamespaceCall::SELECTOR => {
            if gas_limit < READ_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::getNamespaceCall::abi_decode(input).map_err(decode_error)?;

            let ns = match module.query_namespace(&call.namespace) {
                Ok(n) => n,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let ret = IBulletin::getNamespaceCall::abi_encode_returns(&json_bytes(&ns));
            Ok(ok_dispatch(READ_GAS, ret, vec![]))
        }

        IBulletin::getNamespacesCall::SELECTOR => {
            if gas_limit < READ_GAS {
                return Ok(oog_dispatch());
            }

            let namespaces = match module.query_namespaces() {
                Ok(ns) => ns,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let ret = IBulletin::getNamespacesCall::abi_encode_returns(&json_bytes(&namespaces));
            Ok(ok_dispatch(READ_GAS, ret, vec![]))
        }

        IBulletin::getNamespaceCollaboratorsCall::SELECTOR => {
            if gas_limit < READ_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::getNamespaceCollaboratorsCall::abi_decode(input)
                .map_err(decode_error)?;

            let collaborators = match module.query_namespace_collaborators(&call.namespace) {
                Ok(c) => c,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let ret = IBulletin::getNamespaceCollaboratorsCall::abi_encode_returns(&json_bytes(
                &collaborators,
            ));
            Ok(ok_dispatch(READ_GAS, ret, vec![]))
        }

        IBulletin::getNamespacePostsCall::SELECTOR => {
            if gas_limit < READ_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::getNamespacePostsCall::abi_decode(input).map_err(decode_error)?;

            let posts = match module.query_namespace_posts(&call.namespace) {
                Ok(p) => p,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let ret = IBulletin::getNamespacePostsCall::abi_encode_returns(&json_bytes(&posts));
            Ok(ok_dispatch(READ_GAS, ret, vec![]))
        }

        IBulletin::getPostsCall::SELECTOR => {
            if gas_limit < READ_GAS {
                return Ok(oog_dispatch());
            }

            let posts = match module.query_posts() {
                Ok(p) => p,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let ret = IBulletin::getPostsCall::abi_encode_returns(&json_bytes(&posts));
            Ok(ok_dispatch(READ_GAS, ret, vec![]))
        }

        IBulletin::iterateGlobCall::SELECTOR => {
            if gas_limit < READ_GAS {
                return Ok(oog_dispatch());
            }
            let call = IBulletin::iterateGlobCall::abi_decode(input).map_err(decode_error)?;

            let posts = match module.query_iterate_glob(&call.namespace, &call.glob) {
                Ok(p) => p,
                Err(e) => return Ok(err_dispatch(e)),
            };

            let ret = IBulletin::iterateGlobCall::abi_encode_returns(&json_bytes(&posts));
            Ok(ok_dispatch(READ_GAS, ret, vec![]))
        }

        _ => Err(super::unknown_selector("Bulletin", selector)),
    }
}

/// Events index a namespace by its stored identifier, so both accepted
/// spellings of one namespace produce the same topic.
fn namespace_topic(namespace: &str) -> B256 {
    alloy_primitives::keccak256(vera_modules::bulletin::keys::namespace_id(namespace).as_bytes())
}

fn sealed_error(error: BulletinError) -> DispatchReturn {
    match error {
        BulletinError::CorruptDeviceState(_) | BulletinError::CorruptSealedReaderState(_) => {
            Err(super::internal_fault(error))
        }
        other => Ok(err_dispatch(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_sol_types::SolEvent;

    #[test]
    fn malformed_sealed_reader_key_is_an_invalid_argument() {
        let mut bulletin = BulletinModule::new();
        bulletin.seed_sealed_bulletin();
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
        };
        for length in [1215, 1217] {
            let input = IBulletin::setSealedReaderCall {
                namespace: "sealed".into(),
                device: [1; 32].into(),
                publicKey: vec![7; length].into(),
                possession: vec![8; 64].into(),
            }
            .abi_encode();
            assert!(matches!(
                dispatch(
                    &mut bulletin,
                    &mut AcpModule::new(),
                    &VeraModule::new(),
                    &BlockExecCtx::default(),
                    &tx,
                    &input,
                    WRITE_GAS,
                ),
                Err(super::super::ModuleError::Refused {
                    kind: vera_domain::RefusalKind::InvalidArgument,
                    ..
                })
            ));
        }
    }

    #[test]
    fn sealed_calls_fault_on_unreadable_reader_state() {
        let error = BulletinError::CorruptSealedReaderState("invalid reader record".into());
        assert!(matches!(
            sealed_error(error),
            Err(super::super::ModuleError::Fault(_))
        ));
    }

    #[test]
    fn sealed_calls_fault_on_unreadable_device_state() {
        use vera_modules::bulletin::sealed::{Header, KeyWrap, Recipient, SealedPost};
        use vera_modules::kv_store::ModuleKvStore as _;
        use vera_modules::vera::devices::device_key;

        let mut bulletin = BulletinModule::new();
        bulletin.seed_sealed_bulletin();
        let mut acp = AcpModule::new();
        let owner = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let creator = did_from_signer(owner).unwrap();
        let block = BlockExecCtx {
            deployment_id: 9,
            genesis_id: [1; 32],
            ..Default::default()
        };
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: owner.into(),
        };
        let namespace = bulletin
            .register_namespace(&mut acp, &block, &tx, &creator, "sealed")
            .unwrap();
        bulletin
            .enable_sealed_namespace(&mut acp, &creator, &namespace.id)
            .unwrap();

        let mut device = [0x66; 32];
        device[0] = 0x58;
        let mut store = VeraModule::new().store().clone();
        store.put(&device_key(&device), vec![0]);
        let vera = VeraModule::from_store(store);
        let post = SealedPost {
            header: Header {
                deployment_id: block.deployment_id,
                genesis_id: block.genesis_id,
                namespace: namespace.id.clone(),
                publisher: owner.into(),
                envelope_id: [1; 32],
                nonce: [2; 12],
                key_commitment: [2; 32],
                recipients: vec![Recipient {
                    device,
                    admission: 1,
                    key_epoch: 1,
                    key_digest: [3; 32],
                }],
            },
            wraps: vec![KeyWrap {
                encapsulated: [4; 1120],
                ciphertext: [5; 48],
            }],
            ciphertext: vec![6; 20],
        };
        for input in [
            IBulletin::setSealedReaderCall {
                namespace: namespace.id.clone(),
                device: device.into(),
                publicKey: vec![7; 1216].into(),
                possession: vec![8; 64].into(),
            }
            .abi_encode(),
            IBulletin::publishSealedPostCall {
                namespace: namespace.id.clone(),
                payload: post.encode().unwrap().into(),
            }
            .abi_encode(),
        ] {
            assert!(matches!(
                dispatch(&mut bulletin, &mut acp, &vera, &block, &tx, &input, WRITE_GAS),
                Err(super::super::ModuleError::Fault(reason)) if reason.contains("device state is unreadable")
            ));
        }
    }

    #[test]
    fn a_reader_key_without_the_devices_proof_is_refused_as_an_invalid_proof() {
        let mut bulletin = BulletinModule::new();
        bulletin.seed_sealed_bulletin();
        let mut acp = AcpModule::new();
        let owner = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let creator = did_from_signer(owner).unwrap();
        let block = BlockExecCtx {
            deployment_id: 9,
            genesis_id: [1; 32],
            ..Default::default()
        };
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: owner.into(),
        };
        let namespace = bulletin
            .register_namespace(&mut acp, &block, &tx, &creator, "sealed")
            .unwrap();
        bulletin
            .enable_sealed_namespace(&mut acp, &creator, &namespace.id)
            .unwrap();
        let device = ed25519_dalek::SigningKey::from_bytes(&[2; 32])
            .verifying_key()
            .to_bytes();
        let mut vera = VeraModule::new();
        vera.seed_devices([device]).unwrap();
        for possession in [Vec::new(), vec![8; 64]] {
            let input = IBulletin::setSealedReaderCall {
                namespace: namespace.id.clone(),
                device: device.into(),
                publicKey: vec![7; 1216].into(),
                possession: possession.into(),
            }
            .abi_encode();
            let result = dispatch(
                &mut bulletin,
                &mut acp,
                &vera,
                &block,
                &tx,
                &input,
                WRITE_GAS,
            )
            .unwrap();
            assert_eq!(result.refusal, Some(vera_domain::RefusalKind::InvalidProof));
        }
    }

    #[test]
    fn created_post_id_matches_storage_return_and_event() {
        let mut module = BulletinModule::new();
        let mut acp = AcpModule::new();
        let vera = VeraModule::new();
        let block = BlockExecCtx::default();
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
        };
        let register = IBulletin::registerNamespaceCall {
            namespace: "posts".into(),
        };
        let result = dispatch(
            &mut module,
            &mut acp,
            &vera,
            &block,
            &tx,
            &register.abi_encode(),
            WRITE_GAS,
        )
        .unwrap();
        assert!(!result.output.status.is_revert());
        let create = IBulletin::createPostCall {
            namespace: "posts".into(),
            payload: b"payload".to_vec().into(),
            proof: Default::default(),
            artifact: "threshold/share".into(),
        };
        let result = dispatch(
            &mut module,
            &mut acp,
            &vera,
            &block,
            &tx,
            &create.abi_encode(),
            WRITE_GAS,
        )
        .unwrap();
        assert!(!result.output.status.is_revert());
        let posts = module.query_namespace_posts("posts").unwrap();
        assert_eq!(posts.len(), 1);
        let expected: B256 = posts[0].id.parse().unwrap();
        assert_ne!(expected, B256::ZERO);
        assert_eq!(
            IBulletin::createPostCall::abi_decode_returns(&result.output.bytes).unwrap(),
            expected
        );
        assert_eq!(result.logs.len(), 1);
        let event = IBulletin::PostCreated::decode_log(&result.logs[0]).unwrap();
        assert_eq!(event.data.postId, expected);
        assert_eq!(event.data.artifact, create.artifact);
    }

    #[test]
    fn both_spellings_of_a_namespace_share_one_event_topic() {
        let mut module = BulletinModule::new();
        let mut acp = AcpModule::new();
        let vera = VeraModule::new();
        let block = BlockExecCtx::default();
        let tx = TxExecCtx {
            sequence: 0,
            tx_hash: vec![1; 32],
            signer: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
        };
        let writer = "did:key:z6MkmjY8GnV5iJjM2BXSVn4MoDbZZbLffKHsygxC4BLd5v8P";
        let mut topics = Vec::new();
        let mut call = |input: Vec<u8>| {
            let result =
                dispatch(&mut module, &mut acp, &vera, &block, &tx, &input, WRITE_GAS).unwrap();
            assert!(!result.output.status.is_revert());
            assert_eq!(result.logs.len(), 1);
            topics.push(result.logs[0].topics()[1]);
        };
        call(
            IBulletin::registerNamespaceCall {
                namespace: "team".into(),
            }
            .abi_encode(),
        );
        for (namespace, payload) in [("team", "first"), ("bulletin/team", "second")] {
            call(
                IBulletin::createPostCall {
                    namespace: namespace.into(),
                    payload: payload.as_bytes().to_vec().into(),
                    proof: Default::default(),
                    artifact: String::new(),
                }
                .abi_encode(),
            );
        }
        call(
            IBulletin::addCollaboratorCall {
                namespace: "bulletin/team".into(),
                collaboratorDid: writer.into(),
            }
            .abi_encode(),
        );
        call(
            IBulletin::removeCollaboratorCall {
                namespace: "team".into(),
                collaboratorDid: writer.into(),
            }
            .abi_encode(),
        );
        let stored = alloy_primitives::keccak256(b"bulletin/team");
        assert_eq!(topics, vec![stored; 5]);
    }
}
