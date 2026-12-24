//! A device's own approval of a term change.

use commonware_p2p::{Receiver, Sender};
use vera_domain::{DeviceApproval, PublicKey, TermChange, TermError};

use super::{Actor, TermRefusal};

impl<S, R> Actor<S, R>
where
    S: Sender<Name = PublicKey>,
    R: Receiver<Name = PublicKey>,
{
    /// Sign `change` with this device's transport key.
    ///
    /// Two approvals move the active role, so a device signs only what it
    /// can stand behind. The active device gives the role up by announcing
    /// a handover and approves that change alone. A backup approves a holder
    /// its state lists and a cut that voids none of its own blocks.
    ///
    /// A device approves one change per term: two certificates of one term
    /// would each verify. The change is stored before it is signed, so a
    /// device that stops after signing refuses another change for the term
    /// when it runs again. Asked for the stored change again, it signs
    /// again; the signature is deterministic.
    pub(super) fn approve(&mut self, change: &TermChange) -> Result<DeviceApproval, TermRefusal> {
        let seed = self.approval_seed()?;
        self.record_approval(change)?;
        Ok(DeviceApproval::sign(&seed, change))
    }

    fn approval_seed(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, TermRefusal> {
        let seed = self
            .switching()?
            .device_key
            .encode()
            .as_slice()
            .try_into()
            .map_err(|_| TermRefusal::Policy("transport key is not a 32-byte seed".into()))?;
        Ok(zeroize::Zeroizing::new(seed))
    }

    fn record_approval(&mut self, change: &TermChange) -> Result<(), TermRefusal> {
        if change.genesis_id != self.genesis_id {
            return Err(TermError::Deployment.into());
        }
        let held = self
            .seen()
            .max(self.record.deciding().map_or(0, |held| held.change().term));
        if change.term <= held {
            return Err(TermRefusal::Stale {
                offered: change.term,
                held,
            });
        }
        self.record.check_cut(change)?;
        if let Some(refusal) = self.record.contradicts(change) {
            return Err(refusal);
        }
        // A stored vote survives resume, but the proposal fence does not.
        if !self.backup && self.record.handed_over != Some(*change) {
            return Err(TermRefusal::Active);
        }
        if self.record.approved != Some(*change) || !self.record.vote_recorded {
            if self.backup {
                self.stands_behind(change)?;
            }
            let mut record = self.record.clone();
            record.vote_recorded = true;
            record.approved = Some(*change);
            record.store(&self.data_dir)?;
            self.record = record;
        }
        #[cfg(feature = "fault-injection")]
        crate::crash::point(&self.data_dir, "term-approved");
        Ok(())
    }

    #[cfg(feature = "post-quantum")]
    pub(super) fn approve_hybrid(
        &mut self,
        change: &TermChange,
        evidence: &vera_permission::HybridTermEvidence,
    ) -> Result<vera_domain::HybridDeviceApproval, TermRefusal> {
        let device = self.this_device()?;
        let seed = self.approval_seed()?;
        let pq = self.device_seed.as_ref().ok_or_else(|| {
            TermRefusal::Policy("hybrid term approval needs an enrolled device key".into())
        })?;
        let head = self.head();
        if head.height != change.cut.height {
            return Err(TermRefusal::NotAtCut {
                head: head.height,
                cut: change.cut.height,
            });
        }
        if head.block != change.cut.block {
            return Err(TermRefusal::Diverged {
                height: head.height,
            });
        }
        let mut devices = vec![device, change.holder];
        devices.sort_unstable();
        devices.dedup();
        let credentials = evidence
            .verify_credentials(change, &self.genesis_id, &devices, self.finality.as_ref())
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        let credential = &credentials[usize::from(devices[0] != device)];
        let key = vera_crypto::mldsa65::SigningKey::from_seed(pq.bytes());
        if key.public_key() != credential.public_key {
            return Err(TermRefusal::Policy(
                "local device key differs from the certified term credential".into(),
            ));
        }
        self.record_approval(change)?;
        vera_domain::HybridDeviceApproval::sign(
            &seed,
            change,
            credential.admission,
            &key,
            &mut commonware_utils::sys_rng(),
        )
        .map_err(|error| TermRefusal::Policy(error.to_string()))
    }

    #[cfg(feature = "post-quantum")]
    pub(super) fn rpc_route(
        &self,
        address: std::net::SocketAddr,
        challenge: &alloy_primitives::B256,
        request: Option<&vera_domain::HybridRpcRequest>,
    ) -> Result<vera_domain::HybridRpcRoute, TermRefusal> {
        let (device, authorization) = self.hybrid_rpc_holder()?;
        if let Some(request) = request {
            if request.term != authorization.certificate.change {
                return Err(TermRefusal::Policy(
                    "RPC route request names a different term".into(),
                ));
            }
            let peer = self.rpc_requester(&request.device)?;
            request
                .verify(vera_domain::HybridTermDevice {
                    admission: peer.admission,
                    public_key: &peer.public_key,
                })
                .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        }
        self.sign_rpc_route(device, authorization, address, challenge)
    }

    #[cfg(feature = "post-quantum")]
    pub(super) fn discover_hybrid_term(
        &self,
        address: std::net::SocketAddr,
        query: &vera_domain::HybridTermQuery,
    ) -> Result<crate::HybridTermAuthorization, TermRefusal> {
        if query.genesis_id != self.genesis_id {
            return Err(TermError::Deployment.into());
        }
        let (device, authorization) = self.hybrid_rpc_holder()?;
        let peer = self.rpc_requester(&query.device)?;
        query
            .verify(vera_domain::HybridTermDevice {
                admission: peer.admission,
                public_key: &peer.public_key,
            })
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        let held = authorization.certificate.change.term;
        if held <= query.after_term {
            return Err(TermRefusal::Stale {
                offered: held,
                held: query.after_term,
            });
        }
        let statement = self.sign_rpc_route(device, authorization, address, &query.challenge)?;
        let mut response = authorization.clone();
        response.rpc = Some(crate::HybridFollowRoute {
            challenge: query.challenge,
            statement,
        });
        Ok(response)
    }

    #[cfg(feature = "post-quantum")]
    fn rpc_requester(
        &self,
        device: &alloy_primitives::B256,
    ) -> Result<vera_client::devices::DeviceTransportKey, TermRefusal> {
        self.modules
            .read()
            .map_err(|_| TermRefusal::Policy("module state lock poisoned".into()))?
            .vera
            .device_transport(&device.0)
            .map_err(|error| TermRefusal::Policy(error.to_string()))?
            .filter(|key| key.genesis_id == self.genesis_id.0)
            .ok_or_else(|| {
                TermRefusal::Policy("RPC route requester has no active device credential".into())
            })
    }

    #[cfg(feature = "post-quantum")]
    fn hybrid_rpc_holder(
        &self,
    ) -> Result<(alloy_primitives::B256, &crate::HybridTermAuthorization), TermRefusal> {
        use super::Authorization;
        if self.backup {
            return Err(TermRefusal::Backup);
        }
        let device = self.this_device()?;
        if let Some(refusal) = self.displaced(&device) {
            return Err(refusal);
        }
        let Some(Authorization::Hybrid(authorization)) = &self.record.certificate else {
            return Err(TermRefusal::Policy(
                "RPC route requires an accepted hybrid term".into(),
            ));
        };
        Ok((device, authorization))
    }

    #[cfg(feature = "post-quantum")]
    fn sign_rpc_route(
        &self,
        device: alloy_primitives::B256,
        authorization: &crate::HybridTermAuthorization,
        address: std::net::SocketAddr,
        challenge: &alloy_primitives::B256,
    ) -> Result<vera_domain::HybridRpcRoute, TermRefusal> {
        let holder = authorization
            .evidence
            .verify_holder(
                &authorization.certificate,
                &self.genesis_id,
                self.finality.as_ref(),
            )
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        let current = self
            .modules
            .read()
            .map_err(|_| TermRefusal::Policy("module state lock poisoned".into()))?
            .vera
            .device_transport(&device.0)
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        if current.as_ref() != Some(&holder) {
            return Err(TermRefusal::Policy(
                "the hybrid holder no longer has the certified device credential".into(),
            ));
        }
        let pq = self.device_seed.as_ref().ok_or_else(|| {
            TermRefusal::Policy("RPC route requires the holder's enrolled device key".into())
        })?;
        let key = vera_crypto::mldsa65::SigningKey::from_seed(pq.bytes());
        if key.public_key() != holder.public_key {
            return Err(TermRefusal::Policy(
                "local device key differs from the certified term credential".into(),
            ));
        }
        let seed = self.approval_seed()?;
        vera_domain::HybridRpcRoute::sign(
            &authorization.certificate.change,
            address,
            challenge,
            holder.admission,
            &seed,
            &key,
            &mut commonware_utils::sys_rng(),
        )
        .map_err(|error| TermRefusal::Policy(error.to_string()))
    }

    #[cfg(feature = "post-quantum")]
    pub(super) fn restore_rpc_route(
        &self,
        endpoint: &vera_client::HybridRpcEndpoint,
        address: Option<std::net::SocketAddr>,
    ) -> Result<(), TermRefusal> {
        let Some(super::Authorization::Hybrid(authorization)) = &self.record.certificate else {
            return Ok(());
        };
        let change = &authorization.certificate.change;
        let refused = |error: vera_client::ClientError| TermRefusal::Policy(error.to_string());
        if self.backup {
            if let Some(rpc) = &authorization.rpc {
                endpoint
                    .restore(
                        change,
                        &authorization.certificate,
                        &authorization.evidence,
                        &rpc.statement,
                        &rpc.challenge,
                        self.finality.as_ref(),
                    )
                    .map_err(refused)?;
            } else {
                endpoint.hold_term(change).map_err(refused)?;
            }
        } else {
            let address = address.ok_or_else(|| {
                TermRefusal::Policy("the active device has no RPC listener".into())
            })?;
            let challenge = endpoint.challenge().map_err(refused)?;
            let statement = self.rpc_route(address, &challenge, None)?;
            endpoint.claim_for(change, &challenge).map_err(refused)?;
            endpoint
                .restore(
                    change,
                    &authorization.certificate,
                    &authorization.evidence,
                    &statement,
                    &challenge,
                    self.finality.as_ref(),
                )
                .map_err(refused)?;
        }
        Ok(())
    }

    fn stands_behind(&self, change: &TermChange) -> Result<(), TermRefusal> {
        if !self.lists(&change.holder)? {
            return Err(TermRefusal::unknown_device(&change.holder));
        }
        let head = self.head();
        if head.height > change.cut.height {
            return Err(TermRefusal::NotAtCut {
                head: head.height,
                cut: change.cut.height,
            });
        }
        if head.height == change.cut.height && head.block != change.cut.block {
            return Err(TermRefusal::Diverged {
                height: change.cut.height,
            });
        }
        Ok(())
    }
}
