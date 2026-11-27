use crate::lib::constants::{CIRCUIT_COMP_STORAGE_SIZE, MAX_AUTH_SIGS};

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
    // the one inside this commits owner_hash, see proof_root_of_commits. NOT always the signers:
    // ex in a swaptoad fill it's the makers. join_split checks it is the signers
    pub owner_keys_hash: Field,
    pub asset_id: Field,
    pub amount: Field,
    pub shared_nonce: Field,
}

pub struct ProvenCommitLeaf {
    pub giga: ProvenMerkle,
    pub local: ProvenMerkle,
    pub commit: ProvenCommit,
    pub circuit_comp: ProvenCircuitCompStorage,
}

pub struct CircuitCompInputs<let SPENDS: u32> {
    pub proven_commits: [ProvenCommitLeaf; SPENDS],
    // of the owner that signed public_hash
    pub owner_keys_hash: Field,
    pub auth_selectors: [Field; MAX_AUTH_SIGS],
}

pub struct PubKeyOffSets {
    pub x: u32,
    pub y: u32,
}