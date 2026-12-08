//! The device list in this node's state, as the term actor reads it.

use alloy_primitives::B256;
use commonware_p2p::{Receiver, Sender};
use vera_domain::{PublicKey, TermCertificate, TermChange};
use vera_modules::vera::devices::DeviceSet;

use super::{Actor, Device, TermRefusal, device_id};
use crate::DeviceRefusal;

impl<S, R> Actor<S, R>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    /// Whether `devices` may replace the host's address book: it keeps the
    /// devices the stored term needs, the holder of the newest term and the
    /// successor of an announced handover.
    pub(super) fn keeps(&self, devices: &[Device]) -> Result<(), DeviceRefusal> {
        let Some(switching) = &self.switching else {
            return if devices.is_empty() {
                Ok(())
            } else {
                Err(DeviceRefusal::NotSwitching)
            };
        };
        let this = device_id(&switching.device_key.public_key());
        let kept =
            |id: &B256| *id == this || devices.iter().any(|device| device_id(&device.key) == *id);
        if let Some(certificate) = self.record.deciding()
            && !kept(&certificate.change().holder)
        {
            return Err(DeviceRefusal::Holder(certificate.change().holder));
        }
        if let Some(change) = &self.record.handed_over
            && !kept(&change.holder)
        {
            return Err(DeviceRefusal::Successor(change.holder));
        }
        Ok(())
    }

    /// Device approvals a certificate of `change` by devices needs: a
    /// majority of the devices that count at its cut in the device list of
    /// this node's finalized state, read in the term of its newest block, as
    /// [`Self::verify`] judges it.
    pub(super) fn required(&self, change: &TermChange) -> Result<usize, TermRefusal> {
        let term = self.view.guard.tip().map_or(0, |(_, term)| term);
        let counting = self
            .listed()?
            .counting(change.cut.height, change.term, term);
        Ok(vera_domain::term_device_quorum(counting))
    }

    /// Refuse a successor the host gave no address for, or that the device
    /// list in state does not list: no device certificate could hand the
    /// role on from it, and no device would follow it.
    pub(super) fn admits_successor(&self, successor: &PublicKey) -> Result<(), TermRefusal> {
        if self.devices.device(successor).is_none() || !self.lists(&device_id(successor))? {
            return Err(TermRefusal::UnknownDevice(Box::new(successor.clone())));
        }
        Ok(())
    }

    /// Whether the device list at this node's newest block lists `device`.
    pub(super) fn lists(&self, device: &B256) -> Result<bool, TermRefusal> {
        Ok(self
            .listed()?
            .get(&device.0)
            .is_some_and(|entry| entry.removed.is_none()))
    }

    fn listed(&self) -> Result<DeviceSet, TermRefusal> {
        self.modules
            .read()
            .map_err(|_| TermRefusal::Policy("module state lock poisoned".into()))?
            .vera
            .devices()
            .map_err(|error| TermRefusal::Policy(error.to_string()))
    }

    /// Verify `certificate` against the operator policy and the device list
    /// of this node's finalized state, read in the term of its newest block.
    ///
    /// After a hybrid term, and once every listed device holds a transport
    /// key, devices approve only hybrid certificates; the operators' approval
    /// is accepted in either case.
    pub(super) fn verify(&self, certificate: &TermCertificate) -> Result<(), TermRefusal> {
        if let Some(held) = self
            .record
            .deciding()
            .filter(|held| held.classical().is_none())
        {
            certificate.check_after_hybrid(held.change().term)?;
        }
        let (operators, records) = {
            let modules = self
                .modules
                .read()
                .map_err(|_| TermRefusal::Policy("module state lock poisoned".into()))?;
            let operators = modules
                .vera
                .administration()
                .map_err(|error| TermRefusal::Policy(error.to_string()))?
                .ok_or_else(|| TermRefusal::Policy("operator authority is not configured".into()))?
                .policy;
            let records = modules
                .vera
                .device_records()
                .map_err(|error| TermRefusal::Policy(error.to_string()))?;
            (operators, records)
        };
        let term = self.view.guard.tip().map_or(0, |(_, term)| term);
        vera_permission::verify_term_certificate(
            certificate,
            &self.genesis_id,
            &vera_permission::TermPolicy {
                operators: &operators,
                devices: vera_permission::TermDevices::Listed {
                    devices: &records.devices,
                    term,
                    hybrid_only: records.hybrid_only(),
                },
            },
        )?;
        Ok(())
    }

    /// Judge the devices of a hybrid certificate, whose evidence proved them
    /// at its cut, again under the device list of this node's finalized
    /// state, read in the term of its newest block: a removal above the cut
    /// that this node finalized defeats the removed device, as it does a
    /// classical certificate's.
    #[cfg(feature = "post-quantum")]
    pub(super) fn verify_hybrid_devices(
        &self,
        certificate: &vera_domain::HybridTermCertificate,
    ) -> Result<(), TermRefusal> {
        let devices = self.listed()?;
        let term = self.view.guard.tip().map_or(0, |(_, term)| term);
        vera_permission::judge_hybrid_term_devices(certificate, &devices, term)?;
        Ok(())
    }
}
