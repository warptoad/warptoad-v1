use crate::lib::constants::{CIRCUIT_COMP_AUTH_SIZE, CIRCUIT_COMP_STORAGE_SIZE};
use crate::types::{private_inputs::{CommitRecipientData, PubKey}, public_inputs::UnshieldingCommit};

pub struct ProvenCircuitCompStorage {
    pub selector: Field,
    pub storage: [Field; CIRCUIT_COMP_STORAGE_SIZE],
    pub hash: Field,
}

pub struct ProvenMerkle {
    pub root: Field,
    pub index: Field,
}

pub struct ProvenCommit {
    pub hash: Field,
    pub owner_hash: Field,
    pub asset_id: Field,
    pub amount: Field,
    pub shared_nonce: Field,
}

pub struct ProvenCommitLeaf {
    pub giga: ProvenMerkle,
    pub local: ProvenMerkle,
    pub commit: ProvenCommit,
    pub circuit_comp: ProvenCircuitCompStorage,
    pub unproven_owner_keys_hash: Field,
}

pub struct CircuitCompInputs<let SIZE: u32> {
    pub local_root: Field,
    pub giga_root: Field,
    pub current_giga_index: Field,
    pub proof_expire_time_stamp: Field,
    pub historic_time_stamp: Field,
    pub unshielding_commitments: [UnshieldingCommit; SIZE],
    pub message_hashes: [Field; SIZE],
    pub public_hash: Field, // here you can constrain what is done in public
    pub nullifiers: [Field; SIZE],
    pub recipient_commitments_hashes: [Field; SIZE],
    pub recipient_commitments: [CommitRecipientData; SIZE],
    pub actual_amount_recipient_commitments: u32,
    pub spend_commitments_and_roots: [ProvenCommitLeaf; SIZE],
    pub actual_amount_spend_commitments: u32,
    pub nullifier_secret: Field,
    pub auth_sig_inputs: [Field; CIRCUIT_COMP_AUTH_SIZE],
    pub auth_sig_pubkey: PubKey,
    // of the owner that signed public_hash. owner_hash is this one + current_giga_index
    pub owner_keys_hash: Field,
    pub owner_hash: Field,
}

pub struct PubKeyOffSets {
    pub x: u32,
    pub y: u32,
}

pub struct SwapToadStorageOffsets {
    pub pub_key: PubKeyOffSets,
    pub auth_expiry: u32,
    pub shared_nullifier_secret: u32,
}
