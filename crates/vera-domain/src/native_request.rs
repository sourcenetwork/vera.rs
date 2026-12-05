//! Recognized native request envelopes.

use crate::{NativeTx, NativeTxDecodeError};

/// Decoded native request. Decoding does not authenticate its signer.
#[derive(Debug)]
pub enum NativeRequest {
    /// Classical request.
    Bls(NativeTx),
    /// Request with both a BLS signature and an ML-DSA-65 signature.
    #[cfg(feature = "post-quantum")]
    Hybrid(Box<crate::HybridNativeTx>),
}

/// A recognized request failed to decode.
#[derive(Debug, thiserror::Error)]
pub enum NativeRequestError {
    /// Classical request decoding failed.
    #[error(transparent)]
    Bls(#[from] NativeTxDecodeError),
    /// Hybrid request decoding failed.
    #[cfg(feature = "post-quantum")]
    #[error(transparent)]
    Hybrid(#[from] crate::HybridNativeError),
}

impl NativeRequest {
    /// Recognize request tags before decoding.
    pub const fn is_request_type(tag: u8) -> bool {
        #[cfg(feature = "post-quantum")]
        if tag == crate::HYBRID_NATIVE_TX_TYPE {
            return true;
        }
        NativeTx::is_native_tx(tag)
    }

    /// Decode either supported request envelope.
    pub fn decode_wire(wire: &[u8]) -> Result<Self, NativeRequestError> {
        #[cfg(feature = "post-quantum")]
        if wire.first() == Some(&crate::HYBRID_NATIVE_TX_TYPE) {
            return Ok(Self::Hybrid(Box::new(crate::HybridNativeTx::decode_wire(
                wire,
            )?)));
        }
        Ok(Self::Bls(NativeTx::decode_wire(wire)?))
    }

    /// View the command shared by consensus, execution and receipt indexing.
    pub const fn native(&self) -> &NativeTx {
        match self {
            Self::Bls(native) => native,
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(hybrid) => hybrid.native(),
        }
    }

    /// Extract the command after the request has been authenticated.
    pub fn into_native(self) -> NativeTx {
        match self {
            Self::Bls(native) => native,
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(hybrid) => hybrid.into_native(),
        }
    }
}
