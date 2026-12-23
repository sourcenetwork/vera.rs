#[cfg(feature = "runtime")]
use super::{Result, invalid};
use crate::types::Timestamp;
#[cfg(feature = "runtime")]
use orbis_reporting::codec::{
    write_bytes, write_optional_string, write_optional_u64, write_string,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "runtime")]
use sha2::{Digest as _, Sha256};

pub const MAX_OBJECT_REQUEST_BYTES: usize = 512 << 10;
pub const MAX_OBJECT_RECORD_BYTES: usize = 1 << 20;
pub const MAX_PET_FIELD_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Document,
    KeyDerivation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedDocument {
    pub ring_id: String,
    pub document: String,
    pub proof: String,
    pub policy_id: String,
    pub resource: String,
    pub permission: String,
    pub tier: Option<String>,
    pub timestamp: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pet_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pet_tag_proof: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyDerivation {
    pub ring_id: String,
    pub derivation: String,
    pub policy_id: String,
    pub resource: String,
    pub permission: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ThresholdObject {
    Document(EncryptedDocument),
    KeyDerivation(KeyDerivation),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRecord {
    pub id: String,
    pub deployment_root: [u8; 32],
    pub creator: String,
    pub revision: Timestamp,
    pub object: ThresholdObject,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredObject {
    pub id: String,
    pub kind: ObjectKind,
    pub revision: Timestamp,
}

/// The owner-supplied configuration half of a `ZkTicketAuthRecord`. Plain
/// data, like every other type in this file -- defined here rather than in
/// `zk_ticket_auth` (which is `runtime`-gated) because `DelegatedOperation`
/// (`acp::delegated_operation`, not itself `runtime`-gated) and
/// `vera-client`'s own `zk_ticket_auth` module both need it unconditionally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkTicketAuthPayload {
    /// `C = H(protocol_domain, account_scope, K)`, hex-encoded. Public -- a
    /// commitment to the owner's secret `K`, never `K` itself.
    pub owner_secret_commitment: String,
    /// Identifies the approved ZK proof suite (e.g. "groth16-bls12-381-v1").
    pub suite_id: String,
    /// Identifies the approved circuit construction within `suite_id`.
    pub circuit_version: u64,
    /// The verifying key, hex-encoded, in the backend's own canonical form.
    pub verifying_key: String,
    /// Content-addressed digest (hex) of this configuration's proving
    /// artifacts, held in artifact storage elsewhere.
    pub proving_artifacts_digest: Option<String>,
    /// When true, a redemption against this object must *also* carry and
    /// independently verify a second, ACP-resolvable identity alongside
    /// the ticket itself -- see orbis-rs's `docs/zk-ticket-authorization.md`
    /// and `orbis_zk_ticket_core::ZkTicketAuth::require_ticket_and_acp`. Opaque to
    /// this module either way, same as every other field here -- the
    /// chain only stores and returns it, never interprets it. `#[serde(default)]`
    /// so an already-stored record predating this field (JSON, not
    /// protobuf -- this struct's own `deny_unknown_fields` only rejects
    /// *extra* fields, not missing ones) still deserializes, as `false`.
    #[serde(default)]
    pub require_ticket_and_acp: bool,
}

/// The stored ZK ticket-authorization side-record for one object id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkTicketAuthRecord {
    pub object_id: String,
    /// Bumped on every owner-authorized change; absent is revision 0.
    pub revision: u64,
    pub payload: ZkTicketAuthPayload,
}

/// Request to install or update a [`ZkTicketAuthRecord`], as decoded from
/// the precompile's opaque `bytes request` for `setZkTicketAuth`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetZkTicketAuthRequest {
    pub object_id: String,
    /// Compare-and-swap precondition: 0 to install for the first time, or
    /// the revision the caller believes is current to update it.
    pub expected_revision: u64,
    pub payload: ZkTicketAuthPayload,
}

/// Request to delete a [`ZkTicketAuthRecord`], as decoded from the
/// precompile's opaque `bytes request` for `retireZkTicketAuth`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireZkTicketAuthRequest {
    pub object_id: String,
    pub expected_revision: u64,
}

/// Store key for `object_id`'s side-record, exposed so clients can issue
/// certified reads against it directly (see `vera_client::zk_ticket_auth`).
/// Unconditional for the same reason the types above are: `vera-client`
/// calls this regardless of whether `vera-modules`'s own `runtime` feature
/// is enabled for that build.
pub fn zk_ticket_auth_key(object_id: &str) -> Vec<u8> {
    format!("orbis/zk_ticket_auth/v1/{object_id}").into_bytes()
}

#[cfg(feature = "runtime")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Secret {
    enc_cmt: Vec<u8>,
    encrypted_data: Vec<u8>,
    nonce: Vec<u8>,
}
#[cfg(feature = "runtime")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PetTag {
    ephemeral_point: Vec<u8>,
    masked_fingerprint: Vec<u8>,
}
#[cfg(feature = "runtime")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    challenge: Vec<u8>,
    response: Vec<u8>,
}

#[cfg(feature = "runtime")]
fn identifier(id: &str) -> Result<()> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("invalid object or policy identifier"));
    }
    Ok(())
}
#[cfg(feature = "runtime")]
fn text(value: &str, limit: usize) -> Result<()> {
    if value.is_empty() || value.len() > limit || value.contains('\0') {
        return Err(invalid("empty or oversized object field"));
    }
    Ok(())
}
#[cfg(feature = "runtime")]
pub fn object_key(kind: ObjectKind, id: &str) -> Result<Vec<u8>> {
    identifier(id)?;
    let namespace = match kind {
        ObjectKind::Document => "document",
        ObjectKind::KeyDerivation => "derivation",
    };
    Ok(format!("orbis/{namespace}/v1/{id}").into_bytes())
}

impl ThresholdObject {
    pub const fn kind(&self) -> ObjectKind {
        match self {
            Self::Document(_) => ObjectKind::Document,
            Self::KeyDerivation(_) => ObjectKind::KeyDerivation,
        }
    }
    pub fn ring_id(&self) -> &str {
        match self {
            Self::Document(d) => &d.ring_id,
            Self::KeyDerivation(d) => &d.ring_id,
        }
    }
}

#[cfg(feature = "runtime")]
impl ThresholdObject {
    pub fn validate(&self) -> Result<()> {
        self.validated_id().map(drop)
    }

    /// Validate the object and return its identity, parsing its content once.
    pub fn validated_id(&self) -> Result<String> {
        identifier(self.ring_id())?;
        let (policy, resource, permission) = match self {
            Self::Document(d) => {
                text(&d.document, MAX_OBJECT_REQUEST_BYTES)?;
                text(&d.proof, 4096)?;
                if let Some(tier) = &d.tier {
                    text(tier, 256)?;
                }
                (&d.policy_id, &d.resource, &d.permission)
            }
            Self::KeyDerivation(d) => {
                text(&d.derivation, 4096)?;
                (&d.policy_id, &d.resource, &d.permission)
            }
        };
        identifier(policy)?;
        text(resource, 256)?;
        text(permission, 256)?;
        self.id()
    }

    /// Canonical identity used by current Rust Orbis consumers, independent of JSON whitespace.
    pub fn id(&self) -> Result<String> {
        let mut bytes = Vec::new();
        match self {
            Self::Document(d) => {
                if d.document.len() > MAX_OBJECT_REQUEST_BYTES || d.proof.len() > 4096 {
                    return Err(invalid("document or proof exceeds byte limit"));
                }
                let secret: Secret = serde_json::from_str(&d.document).map_err(invalid)?;
                let proof: Proof = serde_json::from_str(&d.proof).map_err(invalid)?;
                write_string(&mut bytes, "orbis/document/v1");
                write_string(&mut bytes, &d.ring_id);
                for field in [
                    &secret.enc_cmt,
                    &secret.encrypted_data,
                    &secret.nonce,
                    &proof.challenge,
                    &proof.response,
                ] {
                    if field.is_empty() {
                        return Err(invalid("empty ciphertext or proof field"));
                    }
                    write_bytes(&mut bytes, field);
                }
                write_string(&mut bytes, &d.policy_id);
                write_string(&mut bytes, &d.resource);
                write_string(&mut bytes, &d.permission);
                write_optional_string(&mut bytes, d.tier.as_deref());
                write_optional_u64(&mut bytes, d.timestamp);
                d.write_pet_attachment(&mut bytes)?;
            }
            Self::KeyDerivation(d) => {
                write_string(&mut bytes, "orbis/key_derivation/v1");
                for field in [
                    &d.ring_id,
                    &d.derivation,
                    &d.policy_id,
                    &d.resource,
                    &d.permission,
                ] {
                    write_string(&mut bytes, field);
                }
            }
        }
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

#[cfg(feature = "runtime")]
impl EncryptedDocument {
    fn write_pet_attachment(&self, bytes: &mut Vec<u8>) -> Result<()> {
        match (self.pet_tag.as_deref(), self.pet_tag_proof.as_deref()) {
            (None, None) => Ok(()),
            (Some(tag), Some(proof)) => {
                text(tag, MAX_PET_FIELD_BYTES)?;
                text(proof, MAX_PET_FIELD_BYTES)?;
                let tag: PetTag = serde_json::from_str(tag).map_err(invalid)?;
                let proof: Proof = serde_json::from_str(proof).map_err(invalid)?;
                for field in [
                    &tag.ephemeral_point,
                    &tag.masked_fingerprint,
                    &proof.challenge,
                    &proof.response,
                ] {
                    if field.is_empty() {
                        return Err(invalid("empty PET tag or proof field"));
                    }
                    write_bytes(bytes, field);
                }
                Ok(())
            }
            _ => Err(invalid("PET tag and proof must be present together")),
        }
    }
}

#[cfg(feature = "runtime")]
impl ObjectRecord {
    pub fn validate(&self, kind: ObjectKind, id: &str) -> Result<()> {
        if self.id != id || self.object.kind() != kind || self.object.validated_id()? != id {
            return Err(invalid("object record identity or revision mismatch"));
        }
        self.validate_binding()
    }

    /// The checks that do not depend on the object's content.
    pub(super) fn validate_binding(&self) -> Result<()> {
        vera_identity::Did::new(&self.creator).map_err(invalid)?;
        if crate::actor::canonical_str(&self.creator) != self.creator
            || self.deployment_root == [0; 32]
            || self.revision.block_height == 0
        {
            return Err(invalid("object record identity or revision mismatch"));
        }
        Ok(())
    }
}
