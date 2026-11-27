use crate::circuit_components::swaptoad::SWAPTOAD_STORAGE_OFFSETS;
use crate::lib::{
    constants::{JOIN_SPLIT_SELECTOR, SWAP_TOAD_SELECTOR},
    hashing::hash_nullifier,
    misc::check_root,
};
use crate::types::internal::{CircuitCompInputs, ProvenCommitLeaf};
use crate::types::private_inputs::PrivInputs;
use crate::types::public_inputs::PubInputs;

pub fn join_split<let DEPTH: u32, let SPENDS: u32, let SENDS: u32, let AUTH_HASH_SIZE: u32>(
    pub_in: PubInputs<SPENDS, SENDS>,
    priv_in: PrivInputs<DEPTH, SPENDS, SENDS, AUTH_HASH_SIZE>,
    circ_in: CircuitCompInputs<SPENDS>,
) {
    for i in 0..SPENDS {
        // ----------- spend commitment --------------------------
        // join_split wakes up only if spend_selector said so.
        if (
            // swaptoad is in here. So you can cancel a trade just by spending it
            (priv_in.spend_selectors[i] == JOIN_SPLIT_SELECTOR) & (i < priv_in.real_spend_commits)
        ) {
            let spend_commit: ProvenCommitLeaf = circ_in.proven_commits[i];
            check_root(
                spend_commit,
                pub_in.roots.local_root,
                pub_in.roots.giga_root,
                "[JOIN_SPLIT] spend_commit",
            );
            // owner (typicaly costumized by circuit components)
            assert(
                spend_commit.commit.owner_keys_hash == circ_in.owner_keys_hash,
                "Every spend commitment in join_split needs to have the owner_keys_hash from the owner signature",
            );

            // nullifier (typicaly customized by circuit components)
            // swaptoad re-uses join_split for cancels. But it derives it differently so we do:
            let nullifier_secret: Field = if (
                spend_commit.circuit_comp.selector == SWAP_TOAD_SELECTOR
            ) {
                spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS.nullifier_secret]
            } else if (spend_commit.circuit_comp.selector == JOIN_SPLIT_SELECTOR) {
                priv_in.owner.nullifier_secret
            } else {
                assert(false, "spend_commit ${i} contains unrecognized circuit_comp_selector");
                0x00
            };
            let nullifier: Field = hash_nullifier(
                nullifier_secret,
                spend_commit.commit.shared_nonce,
                spend_commit.giga.index,
                spend_commit.local.index,
                // proven by the owner_keys_hash assert above. Also for a swaptoad commitment, so a cancel here
                // and a fill in swaptoad give the same nullifier
                circ_in.owner_keys_hash,
            );
            assert(nullifier == pub_in.nullifiers[i], "nullifier mismatch");
        }
    }
}
