//! The marshal mailbox type shared by the node's actors.

use commonware_consensus::simplex::marshal::{core::Mailbox, standard::Standard};

pub(crate) type VeraMarshal =
    Mailbox<crate::runtime_scheme::RuntimeScheme, Standard<vera_domain::Block>>;
