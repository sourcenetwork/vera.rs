//! The registry side of a solo validator's replacement by another device.

use alloy_primitives::{Address, keccak256};

use super::{MemberRecord, error::ValidatorRegistryError};
use crate::vera::VeraModule;

type Result<T> = std::result::Result<T, ValidatorRegistryError>;

/// Registry address of a consensus identity: the last 20 bytes of its Keccak-256.
#[must_use]
pub fn consensus_address(identity: &[u8; 32]) -> Address {
    Address::from_slice(&keccak256(identity)[12..])
}

impl VeraModule {
    /// The only active member, refused unless it holds `outgoing` and no
    /// member holds `incoming` or its address.
    pub(crate) fn sole_validator(
        &self,
        outgoing: &[u8; 32],
        incoming: &[u8; 32],
    ) -> Result<(Address, MemberRecord)> {
        let members = self.registry_members()?;
        let incoming_address = consensus_address(incoming);
        if members.iter().any(|(address, member)| {
            *address == incoming_address || member.consensus_key == *incoming
        }) {
            return Err(ValidatorRegistryError::DuplicateConsensusKey);
        }
        let mut active = members.into_iter().filter(|(_, member)| member.active);
        match (active.next(), active.next()) {
            (Some(sole), None) if sole.1.consensus_key == *outgoing => Ok(sole),
            _ => Err(ValidatorRegistryError::State(
                "a solo successor replaces the only active validator".into(),
            )),
        }
    }

    /// Replace the only active member with `incoming` under a new admission,
    /// keeping its network address, and return the new member's address and admission.
    pub(crate) fn replace_sole_validator(
        &mut self,
        outgoing: &[u8; 32],
        incoming: &[u8; 32],
    ) -> Result<(Address, u64)> {
        let (address, record) = self.sole_validator(outgoing, incoming)?;
        self.delete_member(address);
        let admission = self.next_admission()?;
        let incoming_address = consensus_address(incoming);
        self.put_member(
            incoming_address,
            &MemberRecord {
                consensus_key: *incoming,
                p2p_address: record.p2p_address,
                active: true,
                admission,
                address_sequence: 0,
            },
        );
        Ok((incoming_address, admission))
    }
}
