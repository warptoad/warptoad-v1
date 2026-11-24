use crate::{check_root, lower_or_equal};
use crate::lib::{
    constants::{NON_CIRCUIT_COMP_AUTH_INPUTS, SWAP_TOAD_ORDER_SIZE, SWAP_TOAD_SELECTOR},
    hashing::{hash_nullifier, hash_owner},
};
use crate::types::{
    internal::{CircuitCompInputs, ProvenCommitLeaf, PubKeyOffSets, SwapToadStorageOffsets},
    private_inputs::PubKey,
};

//--------------offsets/constants-------------------
// pub: join_split reads the shared_nullifier_secret slot too, for cancels
pub global SWAPTOAD_STORAGE_OFFSETS: SwapToadStorageOffsets = SwapToadStorageOffsets {
    pub_key: PubKeyOffSets { x: 0, y: 1 },
    auth_expiry: 2,
    shared_nullifier_secret: 3,
};
//------------------------------

// not pub: only swaptoad reads an order
struct SwapToadOrderOffsets {
    maker_new_commit: u32,
    maker_spend_commit: u32,
    message_hashes: u32,
    expiry: u32,
}

global SWAPTOAD_ORDER_OFFSETS: SwapToadOrderOffsets = SwapToadOrderOffsets {
    maker_new_commit: NON_CIRCUIT_COMP_AUTH_INPUTS,
    maker_spend_commit: NON_CIRCUIT_COMP_AUTH_INPUTS + SWAP_TOAD_ORDER_SIZE * 1,
    message_hashes: NON_CIRCUIT_COMP_AUTH_INPUTS + SWAP_TOAD_ORDER_SIZE * 2,
    expiry: NON_CIRCUIT_COMP_AUTH_INPUTS + SWAP_TOAD_ORDER_SIZE * 3,
};

pub fn swaptoad<let SIZE: u32>(
    inputs: CircuitCompInputs<SIZE>,
    spend_selectors: [Field; SIZE],
    auth_selector: Field,
) {
    // swaptoad sleeps if SWAP_TOAD_SELECTOR was never in the auth_sig
    // TODO decide if a SWAP_TOAD_SELECTOR is also used for atomic swap
    // so user can be like: i can swap my commitment crosschain or samechain
    // without having to decide before they put their shit in a commitment
    if (auth_selector == SWAP_TOAD_SELECTOR) {
        // 2 swaptoads in one proof? Or just use atomic toads timelock
        assert(
            inputs.proof_expire_time_stamp.lt(inputs.auth_sig_inputs[SWAPTOAD_ORDER_OFFSETS.expiry]),
            "`proof_expire_time_stamp` needs to be before a swaptoads order expiry",
        );
        assert(inputs.auth_sig_pubkey.x != 0x00, "swaptoad needs an auth signature");
        for i in 0..SWAP_TOAD_ORDER_SIZE {
            // ----spend commit check --------
            let maker_spend_commit: Field =
                inputs.auth_sig_inputs[SWAPTOAD_ORDER_OFFSETS.maker_spend_commit + i];
            if (spend_selectors[i] == SWAP_TOAD_SELECTOR) {
                let in_maker_spend_commit: ProvenCommitLeaf = inputs.spend_commitments_and_roots[i];
                // both spend and auth key usually are at the same security level. Like inside a hardware wallet
                // but offchain order ux is simply more prone to user error, so giving wallet and users to tools
                // to mitigate this issue by simply expiring the ability to sign offchain orders is added here.
                // so bored apes users can somewhat more securely use swaptoad :D
                let commit_auth_expiry: Field = in_maker_spend_commit.circuit_comp.storage[
                    SWAPTOAD_STORAGE_OFFSETS
                        .auth_expiry];
                let nullifier: Field = hash_nullifier(
                    in_maker_spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS
                        .shared_nullifier_secret],
                    in_maker_spend_commit.commit.shared_nonce,
                    in_maker_spend_commit.giga.index,
                    in_maker_spend_commit.local.index,
                    // the makers, not the takers. Proven by the owner_hash assert below
                    in_maker_spend_commit.unproven_owner_keys_hash,
                );
                let owner_hash: Field = hash_owner(
                    in_maker_spend_commit.unproven_owner_keys_hash,
                    in_maker_spend_commit.giga.index,
                );
                let pub_key_storage: PubKey = PubKey {
                    x: in_maker_spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS.pub_key.x
                        ],
                    y: in_maker_spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS.pub_key.y
                        ],
                };
                assert(inputs.auth_sig_pubkey == pub_key_storage, "invalid auth pubkey");
                assert(
                    lower_or_equal(inputs.proof_expire_time_stamp, commit_auth_expiry),
                    "`proof_expire_time_stamp` needs to be before the maker orders spend commitments auth expiry inside the circuit component storage",
                );
                check_root(
                    in_maker_spend_commit,
                    inputs.local_root,
                    inputs.giga_root,
                    "[TOADSWAP] in_maker_spend_commit",
                );
                assert(
                    (inputs.actual_amount_spend_commitments > i),
                    "maker needs to nullify more spend commitments then actual_amount_spend_commitments allows",
                );
                assert(
                    in_maker_spend_commit.giga.index == inputs.current_giga_index,
                    "wrong chain, cannot fill this trade here",
                );
                assert(
                    in_maker_spend_commit.circuit_comp.selector == SWAP_TOAD_SELECTOR,
                    "only commitments with JOIN_SPLIT_SELECTOR can be used to fill a trade",
                );
                assert(
                    in_maker_spend_commit.commit.owner_hash == owner_hash,
                    "owner hash mismatch on swaptoad maker commitment",
                );
                assert(nullifier == inputs.nullifiers[i], "nullifier mismatch");
                assert(
                    (maker_spend_commit == in_maker_spend_commit.commit.hash),
                    "expected maker_spend_commit hash does not line up with in_spend_commit_hash in private inputs",
                );
            } else {
                assert(
                    maker_spend_commit == 0x00,
                    "maker_spend_commit from swaptoad order at ${i} expected the spend_selector to be set to SWAP_TOAD_SELECTOR",
                );
            }
            // --- new_commit check ---
            let maker_new_commit: Field =
                inputs.auth_sig_inputs[SWAPTOAD_ORDER_OFFSETS.maker_new_commit + i];
            if (maker_new_commit != 0x00) {
                let in_new_commit_hash: Field = inputs.recipient_commitments_hashes[i];
                assert(
                    (maker_new_commit == in_new_commit_hash),
                    "expected maker_new_commit hash does not line up with new_commit_hashes in public inputs",
                );
                assert(
                    inputs.unshielding_commitments[i].asset_id == 0x00,
                    "maker commitments cannot unshield",
                );

                // ---- message check (from new commit) ----
                // TODO do:
                // let in_message_hash: Field = inputs.message_hashes[i];
                let in_message_hash: Field = inputs.message_hashes[i];
                let order_message_hash: Field =
                    inputs.auth_sig_inputs[SWAPTOAD_ORDER_OFFSETS.message_hashes + i];
                assert(
                    (order_message_hash == in_message_hash),
                    "expected order_message_hash hash does not line up with message_hashes in public inputs",
                );
            }
            //--------------------------
        }
        // loop above does not go down to every spend commitment.
        // so we ensure here that another circuit component takes care of those
        for i in SWAP_TOAD_ORDER_SIZE..SIZE {
            assert(
                spend_selectors[i] != SWAP_TOAD_SELECTOR,
                "spend selectors out side of the swaptoad order cannot be SWAP_TOAD_SELECTOR",
            );
        }
    } else {
        for i in 0..SIZE {
            assert(
                spend_selectors[i] != SWAP_TOAD_SELECTOR,
                "spend selectors cannot be set to SWAP_TOAD_SELECTOR when auth selector is not SWAP_TOAD_SELECTOR",
            );
        }
    }
}