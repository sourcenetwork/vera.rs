//! X-Wing for SAKE's ephemeral key exchange.

use commonware_cryptography::{Kem, Secret};
use hpke::{Deserializable, Serializable, kem::XWingRejectNonContrib as XWing};
use rand_core10::CryptoRng;

const ENCAPSULATION_KEY_BYTES: usize = 1216;
const CIPHERTEXT_BYTES: usize = 1120;

#[derive(Clone, Copy, Debug)]
pub(crate) struct HybridKem;

impl Kem for HybridKem {
    type DecapsulationKey = <XWing as hpke::kem::Kem>::PrivateKey;
    type EncapsulationKey = [u8; ENCAPSULATION_KEY_BYTES];
    type Ciphertext = [u8; CIPHERTEXT_BYTES];
    type SharedSecret = [u8; 32];

    fn generate(mut rng: impl CryptoRng) -> (Self::DecapsulationKey, Self::EncapsulationKey) {
        let (private, public) = <XWing as hpke::kem::Kem>::gen_keypair_with_rng(&mut rng);
        let mut encoded = [0; ENCAPSULATION_KEY_BYTES];
        public.write_exact(&mut encoded);
        (private, encoded)
    }

    fn encapsulate(
        mut rng: impl CryptoRng,
        encoded: &Self::EncapsulationKey,
    ) -> Option<(Self::Ciphertext, Secret<Self::SharedSecret>)> {
        let public = <XWing as hpke::kem::Kem>::PublicKey::from_bytes(encoded).ok()?;
        let (shared, ciphertext) =
            <XWing as hpke::kem::Kem>::encap_with_rng(&public, None, &mut rng).ok()?;
        let mut encoded = [0; CIPHERTEXT_BYTES];
        ciphertext.write_exact(&mut encoded);
        Some((encoded, Secret::new(shared.0.into())))
    }

    fn decapsulate(
        private: Self::DecapsulationKey,
        encoded: &Self::Ciphertext,
    ) -> Option<Secret<Self::SharedSecret>> {
        let ciphertext = <XWing as hpke::kem::Kem>::EncappedKey::from_bytes(encoded).ok()?;
        let shared = <XWing as hpke::kem::Kem>::decap(&private, None, &ciphertext).ok()?;
        Some(Secret::new(shared.0.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::test_rng;

    #[test]
    fn hybrid_exchange_confirms_both_ciphertext_components() {
        let mut rng = test_rng();
        let (private, public) = HybridKem::generate(&mut rng);
        let (ciphertext, sent) = HybridKem::encapsulate(&mut rng, &public).unwrap();
        let received = HybridKem::decapsulate(private, &ciphertext).unwrap();
        assert_eq!(received, sent);

        let (private, public) = HybridKem::generate(&mut rng);
        let (mut ciphertext, _) = HybridKem::encapsulate(&mut rng, &public).unwrap();
        ciphertext[CIPHERTEXT_BYTES - 32..].fill(0);
        assert!(HybridKem::decapsulate(private, &ciphertext).is_none());

        let (private, public) = HybridKem::generate(&mut rng);
        let (mut ciphertext, sent) = HybridKem::encapsulate(&mut rng, &public).unwrap();
        ciphertext[0] ^= 1;
        let rejected = HybridKem::decapsulate(private, &ciphertext).unwrap();
        assert_ne!(rejected, sent);
    }
}
