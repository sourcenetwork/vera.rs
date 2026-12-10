//! Vera module — identity management and JWS token lifecycle.

/// Solidity ABI interface for the Vera precompile.
#[cfg(feature = "abi")]
pub mod abi;
/// Operator approvals and administrative state transitions.
#[cfg(feature = "runtime")]
pub mod administration;
/// Anchors of other deployments' finalized revisions.
#[cfg(feature = "runtime")]
pub mod anchors;
/// Enrolled native signer keys and post-quantum key changes.
#[cfg(feature = "runtime")]
pub mod command_keys;
#[cfg(feature = "runtime")]
mod delegation;
#[cfg(feature = "runtime")]
pub mod devices;
/// Vera error types.
#[cfg(feature = "runtime")]
pub mod error;
#[cfg(feature = "runtime")]
mod issuer_revocation;
/// Key prefixes and builders for Vera KV storage.
#[cfg(feature = "runtime")]
pub mod keys;
/// Finalized rosters selected for future consensus epochs.
#[cfg(feature = "runtime")]
pub mod membership;
/// Operator-published post-quantum finality checkpoints.
#[cfg(feature = "runtime")]
pub mod mldsa65;
/// Threshold-service node registration and controller authority.
#[cfg(feature = "runtime")]
pub mod nodes;
/// Encrypted documents and signing derivations.
pub mod objects;
#[cfg(feature = "runtime")]
mod operator_key;
#[cfg(feature = "runtime")]
mod passkey_approval;
/// Operator-authorized relay grants.
#[cfg(feature = "runtime")]
pub mod relay;
#[cfg(feature = "runtime")]
mod restoration;
/// Ring lifecycle and participant attestations.
pub mod rings;
/// Device-bound proof of possession for a solo validator successor.
#[cfg(feature = "runtime")]
pub mod solo_successor;
#[cfg(feature = "runtime")]
mod token_expiry;
#[cfg(feature = "runtime")]
mod token_queries;
/// Vera domain types.
#[cfg(feature = "runtime")]
pub mod types;

#[cfg(feature = "runtime")]
use error::VeraError;
#[cfg(feature = "runtime")]
use types::{JWSTokenRecord, JWSTokenStatus};
#[cfg(feature = "runtime")]
use vera_identity::Did;

#[cfg(feature = "runtime")]
use crate::kv_store::{InMemoryKvStore, ModuleKvStore};
#[cfg(feature = "runtime")]
use crate::types::{BlockExecCtx, Timestamp, TxExecCtx};

#[cfg(feature = "runtime")]
type Result<T> = std::result::Result<T, VeraError>;

/// Vera module.
///
/// Manages JWS token invalidation and token lifecycle tracking.
///
/// # KV store layout
///
/// ```text
/// 0x01 || token_hash                                 → JWSTokenRecord (primary)
/// 0x02 || len_prefix(did) || len_prefix(token_hash)  → 0x01 (DID index)
/// 0x03 || len_prefix(acct) || len_prefix(token_hash) → 0x01 (account index)
/// 0x04 || expiry_seconds_be || token_hash           → empty (expiry index)
/// ```
///
/// Token hash: `hex(sha256(raw_bearer_jws_string))`.
///
/// DID and account indices (0x02, 0x03) use length-prefixed composite
/// keys because they encode two variable-length components.
///
/// DID and account indices are presence markers (value=0x01);
/// the full record lives only in the primary 0x01 store.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, Default)]
pub struct VeraModule {
    pub(crate) store: InMemoryKvStore,
    /// Consensus identity that proposed the block being executed: in a home,
    /// the device holding the block's term. Not state; the executor sets it
    /// for each block and a dry run leaves it unset.
    proposer: Option<[u8; 32]>,
}

#[cfg(feature = "runtime")]
impl VeraModule {
    /// Create a new Vera module instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Name the consensus identity that proposed the block about to execute.
    pub const fn set_block_proposer(&mut self, proposer: Option<[u8; 32]>) {
        self.proposer = proposer;
    }

    /// The consensus identity that proposed the block being executed.
    pub(crate) const fn block_proposer(&self) -> Option<[u8; 32]> {
        self.proposer
    }

    /// Read access to the underlying KV store (for serialization).
    pub const fn store(&self) -> &InMemoryKvStore {
        &self.store
    }

    /// Reconstruct from a deserialized store.
    pub const fn from_store(store: InMemoryKvStore) -> Self {
        Self {
            store,
            proposer: None,
        }
    }

    // ── Msg handlers ────────────────────────────────────────────────────

    /// Invalidate a token by its hash.
    ///
    /// The caller must be the token issuer or the token's authorized account.
    /// An issuer that does not sign native requests revokes through
    /// [`Self::invalidate_jws_by_issuer`].
    pub fn invalidate_jws(
        &mut self,
        block_ctx: &BlockExecCtx,
        tx_ctx: &TxExecCtx,
        creator: &Did,
        token_hash: &str,
    ) -> Result<JWSTokenRecord> {
        let record = self
            .get_jws_token(token_hash)?
            .ok_or_else(|| VeraError::TokenNotFound {
                token_hash: token_hash.to_string(),
            })?;
        if record.status == JWSTokenStatus::Invalid {
            return Err(VeraError::TokenAlreadyInvalidated {
                token_hash: token_hash.to_string(),
            });
        }
        let is_issuer = vera_crypto::jwt::matches_issuer(&record.issuer_did, creator.as_ref());
        let is_authorized_account =
            record.authorized_account == crate::actor::canonical_str(&tx_ctx.signer);
        if !is_issuer && !is_authorized_account {
            return Err(VeraError::Unauthorized {
                reason: "caller is neither issuer DID nor authorized account".to_string(),
            });
        }
        self.update_jws_token_status(
            block_ctx,
            token_hash,
            JWSTokenStatus::Invalid,
            &tx_ctx.signer,
        )
    }

    // ── Token records ───────────────────────────────────────────────────

    /// Record a token on first use, or refresh its usage time when already stored.
    ///
    /// A new token that has already expired at block time is rejected.
    pub fn store_or_update_jws_token(
        &mut self,
        block_ctx: &BlockExecCtx,
        bearer_token: &str,
        issuer_did: &Did,
        authorized_account: &str,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> Result<()> {
        let token_hash = Self::hash_jws_token(bearer_token);
        if self.get_jws_token(&token_hash)?.is_some() {
            return self.record_jws_token_usage(block_ctx, &token_hash);
        }
        if expires_at.seconds < block_ctx.timestamp.seconds {
            return Err(VeraError::InvalidJws {
                reason: "token already expired at block time".to_string(),
            });
        }
        let record = JWSTokenRecord {
            token_hash,
            bearer_token: bearer_token.to_string(),
            issuer_did: crate::actor::canonical(issuer_did).to_string(),
            authorized_account: crate::actor::canonical_str(authorized_account).into_owned(),
            issued_at,
            expires_at,
            status: JWSTokenStatus::Valid,
            first_used_at: Some(block_ctx.timestamp.clone()),
            last_used_at: Some(block_ctx.timestamp.clone()),
            invalidated_at: None,
            invalidated_by: String::new(),
        };
        self.set_jws_token(&record)
    }

    /// Update the usage timestamps of a valid, unexpired token.
    pub fn record_jws_token_usage(
        &mut self,
        block_ctx: &BlockExecCtx,
        token_hash: &str,
    ) -> Result<()> {
        let mut record =
            self.get_jws_token(token_hash)?
                .ok_or_else(|| VeraError::TokenNotFound {
                    token_hash: token_hash.to_string(),
                })?;
        if record.status != JWSTokenStatus::Valid
            || record.expires_at.seconds < block_ctx.timestamp.seconds
        {
            return Err(VeraError::InvalidJws {
                reason: "token is invalid or expired".into(),
            });
        }
        if record.first_used_at.is_none() {
            record.first_used_at = Some(block_ctx.timestamp.clone());
        }
        record.last_used_at = Some(block_ctx.timestamp.clone());
        self.set_jws_token(&record)
    }

    /// Look up a token record by hash, rejecting a record stored under another hash.
    pub fn get_jws_token(&self, token_hash: &str) -> Result<Option<JWSTokenRecord>> {
        self.store
            .get(&keys::jws_token_key(token_hash))
            .map(|bytes| {
                let record: JWSTokenRecord = borsh::from_slice(&bytes)
                    .map_err(|e: std::io::Error| VeraError::State(e.to_string()))?;
                if record.token_hash != token_hash {
                    return Err(VeraError::State("token record key mismatch".into()));
                }
                Ok(record)
            })
            .transpose()
    }

    /// List the tokens issued by a DID, within the token query budget.
    pub fn get_jws_tokens_by_did(&self, did: &Did) -> Result<Vec<JWSTokenRecord>> {
        Self::validate_token_selector(did.as_str())?;
        let did = &crate::actor::canonical(did);
        self.collect_tokens(&keys::jws_token_did_prefix(did.as_str()), |record| {
            keys::jws_token_by_did_key(&record.issuer_did, &record.token_hash)
        })
    }

    /// List the tokens authorized for an account, within the token query budget.
    pub fn get_jws_tokens_by_account(&self, account: &str) -> Result<Vec<JWSTokenRecord>> {
        Self::validate_token_selector(account)?;
        let account = &*crate::actor::canonical_str(account);
        self.collect_tokens(&keys::jws_token_account_prefix(account), |record| {
            keys::jws_token_by_account_key(&record.authorized_account, &record.token_hash)
        })
    }

    /// Set a token's status. Invalidation records the block time and, when given,
    /// who invalidated the token.
    pub fn update_jws_token_status(
        &mut self,
        block_ctx: &BlockExecCtx,
        token_hash: &str,
        status: JWSTokenStatus,
        invalidated_by: &str,
    ) -> Result<JWSTokenRecord> {
        let mut record =
            self.get_jws_token(token_hash)?
                .ok_or_else(|| VeraError::TokenNotFound {
                    token_hash: token_hash.to_string(),
                })?;
        record.status = status;
        if record.status == JWSTokenStatus::Invalid {
            record.invalidated_at = Some(block_ctx.timestamp.clone());
            if !invalidated_by.is_empty() {
                record.invalidated_by = crate::actor::canonical_str(invalidated_by).into_owned();
            }
        }
        self.set_jws_token(&record)?;
        Ok(record)
    }

    // ── Storage — JWS Token (primary + indexes) ────────────────────────

    /// Write a token record together with its issuer, account and expiry index entries.
    fn set_jws_token(&mut self, record: &JWSTokenRecord) -> Result<()> {
        Self::validate_token_selector(&record.token_hash)?;
        Self::validate_token_selector(&record.issuer_did)?;
        if record.authorized_account.is_empty() {
            return Err(VeraError::InvalidJws {
                reason: "authorized_account required".to_string(),
            });
        }
        Self::validate_token_selector(&record.authorized_account)?;
        let bytes = borsh::to_vec(record).map_err(|e| VeraError::State(e.to_string()))?;
        if let Some(previous) = self.get_jws_token(&record.token_hash)?
            && let Some(key) = Self::token_expiry_key(&previous)
        {
            self.store.delete(&key);
        }
        if let Some(key) = Self::token_expiry_key(record) {
            self.store.put(&key, Vec::new());
        }
        self.store
            .put(&keys::jws_token_key(&record.token_hash), bytes);
        let did_key = keys::jws_token_by_did_key(&record.issuer_did, &record.token_hash);
        self.store.put(&did_key, vec![0x01]);
        let acct_key =
            keys::jws_token_by_account_key(&record.authorized_account, &record.token_hash);
        self.store.put(&acct_key, vec![0x01]);
        Ok(())
    }

    // ── Storage — Utility ──────────────────────────────────────────────

    /// `hex(sha256(bearer_token))`, the key of a token record.
    fn hash_jws_token(bearer_token: &str) -> String {
        keys::hash_jws_token(bearer_token)
    }
}

/// Parse a `len_prefix(token_hash)` suffix from a secondary index key.
///
/// The secondary index keys end with `len_prefix(token_hash)`:
/// `[hash_len_byte, hash_bytes...]`. Returns `None` if the suffix is
/// malformed (too short, or non-UTF-8 hash bytes).
#[cfg(feature = "runtime")]
fn extract_hash_from_index_suffix(suffix: &[u8]) -> Option<String> {
    if suffix.is_empty() {
        return None;
    }
    let hash_len = suffix[0] as usize;
    if hash_len == 0 || suffix.len() != 1 + hash_len {
        return None;
    }
    std::str::from_utf8(&suffix[1..1 + hash_len])
        .ok()
        .map(str::to_string)
}

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;
    use crate::types::Timestamp;

    const ACCOUNT: &str = "0xAccount1";
    const NEVER_DUE: Timestamp = Timestamp {
        seconds: u64::MAX,
        block_height: 0,
    };

    const fn block_ctx(seconds: u64) -> BlockExecCtx {
        BlockExecCtx {
            genesis_id: [0; 32],
            deployment_id: 9001,
            timestamp: Timestamp {
                seconds,
                block_height: seconds,
            },
        }
    }

    fn make_did(s: &str) -> Did {
        s.parse().expect("valid DID")
    }

    fn sample_record(vera: &mut VeraModule, block_ctx: &BlockExecCtx) -> String {
        let did = make_did("did:key:z6MkTest");
        vera.store_or_update_jws_token(
            block_ctx,
            "bearer-token-abc",
            &did,
            "0xAccount1",
            Timestamp {
                seconds: 1,
                block_height: 1,
            },
            NEVER_DUE,
        )
        .unwrap();
        keys::hash_jws_token("bearer-token-abc")
    }

    #[test]
    fn store_token_and_retrieve() {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(100);
        let did = make_did("did:key:z6MkAlice");
        vera.store_or_update_jws_token(
            &ctx,
            "my-bearer",
            &did,
            ACCOUNT,
            Timestamp {
                seconds: 50,
                block_height: 5,
            },
            NEVER_DUE,
        )
        .unwrap();
        let hash = keys::hash_jws_token("my-bearer");
        let record = vera.get_jws_token(&hash).unwrap().unwrap();
        assert_eq!(record.bearer_token, "my-bearer");
        assert_eq!(record.issuer_did, did.to_string());
        assert_eq!(record.authorized_account, ACCOUNT);
        assert_eq!(record.status, JWSTokenStatus::Valid);
        assert_eq!(record.first_used_at, Some(ctx.timestamp.clone()));
        assert_eq!(record.last_used_at, Some(ctx.timestamp));
    }

    #[test]
    fn store_token_requires_account() {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(100);
        let did = make_did("did:key:z6MkBob");
        let before = vera.store.serialize();
        let err = vera
            .store_or_update_jws_token(&ctx, "bearer", &did, "", Timestamp::default(), NEVER_DUE)
            .unwrap_err();
        assert!(matches!(err, VeraError::InvalidJws { .. }));
        assert_eq!(vera.store.serialize(), before);
    }

    #[test]
    fn store_token_rejects_zero_expiry_as_expired() {
        let mut vera = VeraModule::new();
        let did = make_did("did:key:z6MkBob");
        let err = vera
            .store_or_update_jws_token(
                &block_ctx(100),
                "bearer",
                &did,
                ACCOUNT,
                Timestamp::default(),
                Timestamp::default(),
            )
            .unwrap_err();
        assert!(matches!(err, VeraError::InvalidJws { .. }));
    }

    #[test]
    fn store_token_rejects_pre_expired() {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(200);
        let did = make_did("did:key:z6MkCarol");
        let err = vera
            .store_or_update_jws_token(
                &ctx,
                "expired-bearer",
                &did,
                ACCOUNT,
                Timestamp {
                    seconds: 100,
                    block_height: 10,
                },
                Timestamp {
                    seconds: 100,
                    block_height: 10,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VeraError::InvalidJws { .. }));
    }

    #[test]
    fn record_usage_updates_timestamps() {
        let mut vera = VeraModule::new();
        let ctx1 = block_ctx(100);
        let did = make_did("did:key:z6MkDave");
        vera.store_or_update_jws_token(
            &ctx1,
            "token-dave",
            &did,
            ACCOUNT,
            Timestamp::default(),
            NEVER_DUE,
        )
        .unwrap();
        let hash = keys::hash_jws_token("token-dave");
        let ctx2 = block_ctx(200);
        vera.record_jws_token_usage(&ctx2, &hash).unwrap();
        let record = vera.get_jws_token(&hash).unwrap().unwrap();
        assert_eq!(record.first_used_at, Some(ctx1.timestamp));
        assert_eq!(record.last_used_at, Some(ctx2.timestamp));
    }

    #[test]
    fn idempotent_store_updates_usage() {
        let mut vera = VeraModule::new();
        let ctx1 = block_ctx(100);
        let did = make_did("did:key:z6MkEve");
        vera.store_or_update_jws_token(
            &ctx1,
            "token-eve",
            &did,
            ACCOUNT,
            Timestamp::default(),
            NEVER_DUE,
        )
        .unwrap();
        let ctx2 = block_ctx(200);
        vera.store_or_update_jws_token(
            &ctx2,
            "token-eve",
            &did,
            ACCOUNT,
            Timestamp::default(),
            NEVER_DUE,
        )
        .unwrap();
        let hash = keys::hash_jws_token("token-eve");
        let record = vera.get_jws_token(&hash).unwrap().unwrap();
        assert_eq!(record.last_used_at, Some(ctx2.timestamp));
    }

    #[test]
    fn update_status_to_invalid() {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(100);
        let hash = sample_record(&mut vera, &ctx);
        let ctx2 = block_ctx(200);
        vera.update_jws_token_status(&ctx2, &hash, JWSTokenStatus::Invalid, "0xAdmin")
            .unwrap();
        let record = vera.get_jws_token(&hash).unwrap().unwrap();
        assert_eq!(record.status, JWSTokenStatus::Invalid);
        assert_eq!(record.invalidated_at, Some(ctx2.timestamp));
        assert_eq!(record.invalidated_by, "0xAdmin");
    }

    #[test]
    fn get_tokens_by_did() {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(100);
        let _ = sample_record(&mut vera, &ctx);
        let did = make_did("did:key:z6MkTest");
        let tokens = vera.get_jws_tokens_by_did(&did).unwrap();
        assert_eq!(tokens.len(), 1);
    }

    #[test]
    fn get_tokens_by_account() {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(100);
        let _ = sample_record(&mut vera, &ctx);
        let tokens = vera.get_jws_tokens_by_account("0xAccount1").unwrap();
        assert_eq!(tokens.len(), 1);
    }

    #[test]
    fn hash_jws_token_delegates_to_keys() {
        let h1 = VeraModule::hash_jws_token("test");
        let h2 = keys::hash_jws_token("test");
        assert_eq!(h1, h2);
    }

    #[test]
    fn extract_hash_from_index_suffix_empty() {
        assert!(extract_hash_from_index_suffix(&[]).is_none());
    }

    #[test]
    fn extract_hash_from_index_suffix_truncated() {
        assert!(extract_hash_from_index_suffix(&[10, b'a']).is_none());
    }

    #[test]
    fn extract_hash_from_index_suffix_valid() {
        let hash = "abc123";
        let mut suffix = vec![hash.len() as u8];
        suffix.extend_from_slice(hash.as_bytes());
        assert_eq!(extract_hash_from_index_suffix(&suffix).unwrap(), hash);
    }

    // ── Handler tests ────────────────────────────────────────────────

    fn tx_ctx(signer: &str) -> TxExecCtx {
        TxExecCtx {
            sequence: 0,
            tx_hash: vec![0xAA],
            signer: signer.to_string(),
        }
    }

    fn vera_with_token() -> (VeraModule, String) {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(100);
        let did = make_did("did:key:z6MkTest");
        vera.store_or_update_jws_token(
            &ctx,
            "bearer-token-abc",
            &did,
            "0xAccount1",
            Timestamp {
                seconds: 1,
                block_height: 1,
            },
            NEVER_DUE,
        )
        .unwrap();
        let hash = keys::hash_jws_token("bearer-token-abc");
        (vera, hash)
    }

    #[test]
    fn invalidate_jws_by_issuer_did() {
        let (mut vera, hash) = vera_with_token();
        let bctx = block_ctx(200);
        let tctx = tx_ctx("some-other-account");
        let creator = make_did("did:key:z6MkTest");
        let result = vera.invalidate_jws(&bctx, &tctx, &creator, &hash).unwrap();
        assert_eq!(result.status, JWSTokenStatus::Invalid);
        let record = vera.get_jws_token(&hash).unwrap().unwrap();
        assert_eq!(record.status, JWSTokenStatus::Invalid);
        assert_eq!(record.invalidated_by, "some-other-account");
    }

    #[test]
    fn invalidate_jws_by_authorized_account() {
        let (mut vera, hash) = vera_with_token();
        let bctx = block_ctx(200);
        let tctx = tx_ctx("0xAccount1");
        let creator = make_did("did:key:z6MkOther");
        let result = vera.invalidate_jws(&bctx, &tctx, &creator, &hash).unwrap();
        assert_eq!(result.status, JWSTokenStatus::Invalid);
    }

    #[test]
    fn invalidate_jws_unauthorized() {
        let (mut vera, hash) = vera_with_token();
        let bctx = block_ctx(200);
        let tctx = tx_ctx("0xWrongAccount");
        let creator = make_did("did:key:z6MkWrong");
        let err = vera
            .invalidate_jws(&bctx, &tctx, &creator, &hash)
            .unwrap_err();
        assert!(matches!(err, VeraError::Unauthorized { .. }));
    }

    #[test]
    fn invalidate_jws_already_invalid() {
        let (mut vera, hash) = vera_with_token();
        let bctx = block_ctx(200);
        let tctx = tx_ctx("0xAccount1");
        let creator = make_did("did:key:z6MkTest");
        vera.invalidate_jws(&bctx, &tctx, &creator, &hash).unwrap();
        let err = vera
            .invalidate_jws(&bctx, &tctx, &creator, &hash)
            .unwrap_err();
        assert!(matches!(err, VeraError::TokenAlreadyInvalidated { .. }));
    }

    #[test]
    fn invalidate_jws_not_found() {
        let mut vera = VeraModule::new();
        let bctx = block_ctx(200);
        let tctx = tx_ctx("0xAccount1");
        let creator = make_did("did:key:z6MkTest");
        let err = vera
            .invalidate_jws(&bctx, &tctx, &creator, "nonexistent")
            .unwrap_err();
        assert!(matches!(err, VeraError::TokenNotFound { .. }));
    }

    #[test]
    fn check_and_update_expired_tokens_sweeps() {
        let mut vera = VeraModule::new();
        let ctx = block_ctx(100);
        let did = make_did("did:key:z6MkExpiry");
        vera.store_or_update_jws_token(
            &ctx,
            "expiring-token",
            &did,
            ACCOUNT,
            Timestamp::default(),
            Timestamp {
                seconds: 150,
                block_height: 150,
            },
        )
        .unwrap();
        let hash = keys::hash_jws_token("expiring-token");
        let record = vera.get_jws_token(&hash).unwrap().unwrap();
        assert_eq!(record.status, JWSTokenStatus::Valid);

        let sweep_ctx = block_ctx(200);
        vera.check_and_update_expired_tokens(&sweep_ctx).unwrap();
        let record = vera.get_jws_token(&hash).unwrap().unwrap();
        assert_eq!(record.status, JWSTokenStatus::Invalid);
        assert!(record.invalidated_by.is_empty());
    }

    #[test]
    fn check_and_update_keeps_tokens_until_their_deadline_passes() {
        let mut vera = VeraModule::new();
        let hash = sample_record(&mut vera, &block_ctx(100));
        for seconds in [999_999, NEVER_DUE.seconds] {
            vera.check_and_update_expired_tokens(&block_ctx(seconds))
                .unwrap();
            let record = vera.get_jws_token(&hash).unwrap().unwrap();
            assert_eq!(record.status, JWSTokenStatus::Valid);
        }
    }
}
