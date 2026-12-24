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
    fn hybrid_kem_rejects_noncontributing_keys_and_implicitly_rejects_bad_mlkem() {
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

    #[test]
    fn hybrid_exchange_authenticates_both_ciphertext_components() {
        use commonware_codec::{Copying, DecodeExt as _, Encode as _};
        use commonware_cryptography::{Signer as _, handshake::sake};
        use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey};

        let mut rng = test_rng();
        let version = sake::Version::V2(crate::transport_suites::HYBRID_SCHEME);
        for tamper in [None, Some(0), Some(CIPHERTEXT_BYTES - 32)] {
            let dialer = PrivateKey::<MlDsa65>::decode(Copying(&[1; 32])).unwrap();
            let listener = PrivateKey::<MlDsa65>::decode(Copying(&[2; 32])).unwrap();
            let peer = dialer.public_key();
            let (dial, syn) = sake::dial_start(
                &mut rng,
                sake::Context::<_, _, HybridKem>::new(
                    b"test",
                    0,
                    0..1,
                    dialer,
                    listener.public_key(),
                    version,
                ),
                sake::Names::new(b"a", b"b"),
            );
            let (listen, response) = sake::listen_start(
                &mut rng,
                sake::Context::<_, _, HybridKem>::new(b"test", 0, 0..1, listener, peer, version),
                sake::Names::new(b"b", b"a"),
                syn,
            )
            .unwrap();
            let mut wire = response.encode().to_vec();
            if let Some(offset) = tamper {
                // The SAKE SynAck starts with a u64 timestamp followed by the X-Wing ciphertext.
                wire[size_of::<u64>() + offset] ^= 1;
            }
            let response = sake::SynAck::decode(Copying(wire.as_slice())).unwrap();
            let result = sake::dial_end(dial, response);
            if tamper.is_some() {
                assert!(matches!(result, Err(sake::Error::InvalidSignature)));
            } else {
                let (ack, _) = result.unwrap();
                sake::listen_end(listen, ack).unwrap();
            }
        }
    }
}
