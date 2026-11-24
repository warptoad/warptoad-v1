pub struct PubRootsAndIndexes {
    pub local_root: Field,
    pub local_edge_index: Field,
    pub giga_root: Field,
    pub giga_edge_index: Field,
    pub current_giga_index: Field,
}
pub struct TimeStamps {
    //timestamps: never possible the read the exact time rn, but with these 2 you can get a range
    pub proof_expire_time_stamp: Field,
    pub historic_time_stamp: Field,
}

// every time asset_id == 0, this one not un_shielding
// any index of unshielded_commitment corresponds to pub recipient_commitments_hashes
// and those should get skipped in merkle tree insertion
pub struct UnshieldingCommit {
    pub recipient: Field,
    pub amount: Field,
    // preimage of asset_id is public too. So the contract can skip the poseidon2 hash and just compare these
    // with what the wrapper factory returns
    pub packed_giga_ranges_0: Field,
    pub packed_giga_ranges_1: Field,
    pub asset_id: Field,
    pub wrapper_id: Field,
}

pub struct PubInputs<let SIZE: u32> {
    pub roots: PubRootsAndIndexes,
    pub time_stamps: TimeStamps,
    pub public_hash: Field,
    pub message_hashes: [Field; SIZE],
    pub unshielding_commitments: [UnshieldingCommit; SIZE],
    pub nullifiers: [Field; SIZE], // to make `spend_commitments` un spendable
    pub recipient_commitments_hashes: [Field; SIZE],
}
