use crate::check_root;
use crate::circuit_components::swaptoad::SWAPTOAD_STORAGE_OFFSETS;
use crate::lib::{constants::{JOIN_SPLIT_SELECTOR, SWAP_TOAD_SELECTOR}, hashing::hash_nullifier};
use crate::types::internal::{CircuitCompInputs, ProvenCommitLeaf};

pub fn join_split<let SIZE: u32>(
    inputs: CircuitCompInputs<SIZE>,
    spend_selectors: [Field; SIZE],
    // join_split does not care about auth
    auth_selector: Field,
) {
    for i in 0..SIZE {
        // ----------- spend commitment --------------------------
        // join_split wakes up only if spend_selector said so.
        if (
            // swaptoad is in here. So you can cancel a trade just by spending it
            (spend_selectors[i] == JOIN_SPLIT_SELECTOR)
                & (i < inputs.actual_amount_spend_commitments)
        ) {
            let spend_commitment: ProvenCommitLeaf = inputs.spend_commitments_and_roots[i];
            check_root(
                spend_commitment,
                inputs.local_root,
                inputs.giga_root,
                "[JOIN_SPLIT] spend_commitment",
            );
            // owner (typicaly costumized by circuit components)
            assert(
                spend_commitment.commit.owner_hash == inputs.owner_hash,
                "Every spend commitment in join_split needs to have the owner_hash from the owner signature",
            );
            // assert(
            //     spend_commitment.circuit_comp_selector == spend_selectors[i],
            //     "can't spend this commitment",
            // );

            // nullifier (typicaly customized by circuit components)
            // swaptoad re-uses join_split for cancels. But it derives it differently so we do:
            let nullifier_secret: Field = if (
                spend_commitment.circuit_comp.selector == SWAP_TOAD_SELECTOR
            ) {
                spend_commitment.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS
                    .shared_nullifier_secret]
            } else if (spend_commitment.circuit_comp.selector == JOIN_SPLIT_SELECTOR) {
                inputs.nullifier_secret
            } else {
                assert(false, "spend_commitment ${i} contains unrecognized circuit_comp_selector");
                0x00
            };
            let nullifier: Field = hash_nullifier(
                nullifier_secret,
                spend_commitment.commit.shared_nonce,
                spend_commitment.giga.index,
                spend_commitment.local.index,
                // proven by the owner_hash assert above. Also for a swaptoad commitment, so a cancel here
                // and a fill in swaptoad give the same nullifier
                inputs.owner_keys_hash,
            );
            assert(nullifier == inputs.nullifiers[i], "nullifier mismatch");
        }
    }
}