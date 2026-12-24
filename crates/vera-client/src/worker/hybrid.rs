use alloy_primitives::{Address, Bytes};
use serde::{Deserialize, Serialize};
use vera_crypto::mldsa65::{PUBLIC_KEY_BYTES, SigningKey, TryCryptoRng};
use vera_domain::{HybridNativeTx, HybridSigningContext};
use vera_modules::vera::command_keys::CommandKeyRecord;

use super::{ClientError, MAX_WIRE_BYTES, NativeWorker, failure};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    genesis_id: [u8; 32],
    generation: u64,
    public_key: Bytes,
}

impl Binding {
    pub(super) fn validate(&self) -> Result<(), ClientError> {
        let _ = self.public_key()?;
        if self.genesis_id == [0; 32] || self.generation == 0 {
            return Err(failure("invalid hybrid worker genesis or key generation"));
        }
        Ok(())
    }

    fn public_key(&self) -> Result<&[u8; PUBLIC_KEY_BYTES], ClientError> {
        let key: &[u8; PUBLIC_KEY_BYTES] = self
            .public_key
            .as_ref()
            .try_into()
            .map_err(|_| failure("invalid hybrid worker public key width"))?;
        if key == &[0; PUBLIC_KEY_BYTES] {
            return Err(failure("invalid hybrid worker public key"));
        }
        Ok(key)
    }

    pub(super) fn verify(&self, tx: &HybridNativeTx) -> Result<(), ClientError> {
        if tx.generation() != self.generation {
            return Err(failure(
                "pending hybrid request key generation does not match the journal",
            ));
        }
        tx.verify(&self.genesis_id, self.public_key()?)
            .map_err(failure)?;
        Ok(())
    }
}

impl NativeWorker {
    /// Persist a hybrid request using the worker's reserved native sequence.
    ///
    /// Pass the recipient deployment's trusted genesis ID and the current
    /// certified record for this worker. The replacement key remains in the
    /// caller's secret store. An identical retry returns the recorded envelope.
    /// A newer certified generation may rewrap only the exact pending command,
    /// preserving its sequence and receipt identifier.
    pub fn prepare_hybrid(
        &mut self,
        target: Address,
        calldata: Bytes,
        genesis_id: [u8; 32],
        certified: &CommandKeyRecord,
        key: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<&[u8], ClientError> {
        let pending = self.matches_pending(target, &calldata)?;
        if key.public_key() != certified.public_key {
            return Err(failure("hybrid signing key differs from the certified key"));
        }
        let binding = Binding {
            genesis_id,
            generation: certified.generation,
            public_key: Bytes::copy_from_slice(&certified.public_key),
        };
        binding.validate()?;
        let prior = self.journal.hybrid.as_ref();
        if let Some(prior) = prior
            && (binding.genesis_id != prior.genesis_id
                || binding.generation < prior.generation
                || (binding.generation == prior.generation && binding != *prior))
        {
            return Err(failure(
                "hybrid worker binding conflicts with the durable journal",
            ));
        }
        if pending && prior == Some(&binding) {
            return Ok(self.journal.pending.as_deref().expect("matched request"));
        }

        if calldata.len() > MAX_WIRE_BYTES {
            return Err(failure("request exceeds its byte limit"));
        }
        let context = HybridSigningContext {
            genesis_id,
            generation: binding.generation,
        };
        let wire = self
            .signer
            .sign_hybrid_native_tx_with_sequence(
                target,
                calldata,
                self.journal.next_sequence,
                &context,
                key,
                rng,
            )
            .map_err(failure)?;
        let mut next = self.journal.clone();
        next.pending = Some(wire.into());
        next.hybrid = Some(binding);
        self.replace_journal(next)?;
        Ok(self
            .journal
            .pending
            .as_deref()
            .expect("prepared hybrid request"))
    }
}
