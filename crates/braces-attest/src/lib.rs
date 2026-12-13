//! 4D blast-radius routing, agent-context-isolated L1 human ACCEPT guard, Stage-2 contract lock, and In-Toto v1.0 attestations.

pub mod error;
pub mod guard;
pub mod intoto;
pub mod router;

pub use error::AttestError;
pub use guard::{
    ContractLockFile, HumanAcceptReceipt, lock_stage2_contracts, record_human_accept,
    sha256_bytes, verify_stage3_integrity,
};
pub use intoto::{
    BracesAttestationPredicate, InTotoStatement, InTotoSubject, compute_diff_sha256,
    sign_attestation, verify_attestation,
};
pub use router::{BlastRadiusInput, RoutingDecision, RoutingTrack, classify_blast_radius};
