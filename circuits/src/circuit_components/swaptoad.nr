use crate::lib::constants::MAX_TOAD_SWAPS;
use crate::lib::{
    constants::{
        NON_CIRCUIT_COMP_AUTH_INPUTS, SWAP_TOAD_SELECTOR,
        SWAPTOAD_MAX_SPENDS,
    },
    hashing::hash_nullifier,
    misc::{check_root, lower_or_equal},
};
use crate::lib::constants::SWAPTOAD_MAX_SENDS;
use crate::types::{
    internal::{CircuitCompInputs, ProvenCommitLeaf, PubKeyOffSets},
    private_inputs::PubKey,
};
use crate::types::private_inputs::AuthInputs;
use crate::types::private_inputs::PrivInputs;
use crate::types::public_inputs::PubInputs;
use crate::types::public_inputs::PubRootsAndIndexes;

// To leave room so taker can unshield 1 commit to pay the fee. And besides 1 commit is always made by taker, unkown ahead of time by maker
// not used for spend slots since: some swaps are used as a gifting mechanism, so spend should be able to start at 0
global SWAPTOAD_FIRST_MAKER_NEW_COMMIT_SLOT: u32 = 1;

//--------------offsets/constants-------------------
pub struct SwapToadStorageOffsets {
    pub pub_key: PubKeyOffSets,
    pub auth_expiry: u32,
    pub nullifier_secret: u32,
}

// pub: join_split reads the shared_nullifier_secret slot too, for cancels
pub global SWAPTOAD_STORAGE_OFFSETS: SwapToadStorageOffsets = SwapToadStorageOffsets {
    pub_key: PubKeyOffSets { x: 0, y: 1 },
    auth_expiry: 2,
    nullifier_secret: 3,
};
//------------------------------

// not pub: only swaptoad reads an order
struct SwapToadOrderOffsets {
    new_commits: u32,
    spend_commits: u32,
    message_hashes: u32,
    expiry: u32,
}

global SWAPTOAD_ORDER_OFFSETS: SwapToadOrderOffsets = SwapToadOrderOffsets {
    spend_commits: NON_CIRCUIT_COMP_AUTH_INPUTS,
    new_commits: NON_CIRCUIT_COMP_AUTH_INPUTS + SWAPTOAD_MAX_SPENDS,
    message_hashes: NON_CIRCUIT_COMP_AUTH_INPUTS + SWAPTOAD_MAX_SPENDS + SWAPTOAD_MAX_SENDS,
    expiry: NON_CIRCUIT_COMP_AUTH_INPUTS
        + SWAPTOAD_MAX_SPENDS
        + SWAPTOAD_MAX_SENDS
        + SWAPTOAD_MAX_SENDS,
};
// TODO find good place for static asserts like this
// std::static_assert(
//     SWAPTOAD_ORDER_OFFSETS.expiry + SWAP_TOAD_MISC_AUTH_INPUTS == AUTH_HASH_SIZE,
//     "the swaptoad order does not fill the auth inputs exactly, check SWAPTOAD_ORDER_OFFSETS",
// );
fn check_spend(
    spend_selector: Field,
    spend_commit: ProvenCommitLeaf,
    auth_spend_commit: Field,
    pub_key: PubKey,
    proof_expire_time_stamp: Field,
    roots: PubRootsAndIndexes,
    pub_nullifier: Field,
) {
    assert(
        spend_selector == SWAP_TOAD_SELECTOR,
        "Swaptoad can only spend commitments with the SWAP_TOAD_SELECTOR",
    );
    check_root(
        spend_commit,
        roots.local_root,
        roots.giga_root,
        "[TOADSWAP] spend_commit",
    );
    // note: nullifier_secret is stored differently so taker never learns makers spend pubkey
    let nullifier_secret: Field =
        spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS.nullifier_secret];
    let nullifier: Field = hash_nullifier(
        nullifier_secret,
        spend_commit.commit.shared_nonce,
        spend_commit.giga.index,
        spend_commit.local.index,
        // the makers, not the takers. Proven in proof_root_of_commits: it is the one inside this commit
        spend_commit.commit.owner_keys_hash,
    );
    assert(nullifier == pub_nullifier, "nullifier mismatch");
    // ------------ swaptoad specific checks --------------------------
    assert(
        (auth_spend_commit == spend_commit.commit.hash),
        "maker_spend_commit was not authorized to be spend or the hash does not line up with in_spend_commit_hash in private inputs ",
    );
    let pub_key_storage: PubKey = PubKey {
        x: spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS.pub_key.x],
        y: spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS.pub_key.y],
    };
    let commit_auth_expiry: Field =
        spend_commit.circuit_comp.storage[SWAPTOAD_STORAGE_OFFSETS.auth_expiry];
    // TODO we can do a cheaper check. timestamp does not need the full amount of bits
    assert(
        lower_or_equal(proof_expire_time_stamp, commit_auth_expiry),
        "`proof_expire_time_stamp` needs to be before the maker orders spend commitments auth expiry inside the circuit component storage",
    );
    assert(pub_key == pub_key_storage, "invalid auth pubkey");
    assert(
        spend_commit.giga.index == roots.current_giga_index,
        "wrong chain, cannot fill this trade here",
    );
    assert(
        spend_commit.circuit_comp.selector == SWAP_TOAD_SELECTOR,
        "only commitments with SWAP_TOAD_SELECTOR can be used to fill a trade",
    );
}

fn check_new(
    new_commit: Field,
    auth_message: Field,
    pub_message: Field,
    pub_commit: Field,
    unshield_asset_id: Field,
) {
    assert(
        (new_commit == pub_commit),
        "expected maker_new_commit hash does not line up with new_commit_hashes in public inputs",
    );
    assert(
        (pub_message == auth_message),
        "expected order_message_hash hash does not line up with message_hashes in public inputs",
    );
    assert(unshield_asset_id == 0x00, "maker commitments cannot unshield");
}

fn check_sig<let AUTH_HASH_SIZE: u32>(
    auth: AuthInputs<AUTH_HASH_SIZE>,
    proof_expire_time_stamp: Field,
) {
    assert(
        proof_expire_time_stamp.lt(auth.inputs[SWAPTOAD_ORDER_OFFSETS.expiry]),
        "`proof_expire_time_stamp` needs to be before a swaptoads order expiry",
    );
    assert(auth.pub_key.x != 0x00, "swaptoad needs an auth signature");
}

fn check_commits<let DEPTH: u32, let SPENDS: u32, let SENDS: u32, let AUTH_HASH_SIZE: u32>(
    priv_in: PrivInputs<DEPTH, SPENDS, SENDS, AUTH_HASH_SIZE>,
    pub_in: PubInputs<SPENDS, SENDS>,
    circ_in: CircuitCompInputs<SPENDS>,
    auth: AuthInputs<AUTH_HASH_SIZE>,
    mut next_spend_curr: u32,
    mut next_new_curr: u32,
) -> (u32, u32) {
    for j in 0..SWAPTOAD_MAX_SPENDS {
        // ----spend commit check --------
        let auth_spend_commit: Field = auth.inputs[SWAPTOAD_ORDER_OFFSETS.spend_commits + j];
        if (auth_spend_commit != 0x00) {
            let spend_selector: Field = priv_in.spend_selectors[next_spend_curr];
            assert(
                (priv_in.real_spend_commits > next_spend_curr),
                "maker needs to nullify more spend commitments then real_spend_commits allows",
            );
            let spend_commit: ProvenCommitLeaf = circ_in.proven_commits[next_spend_curr];
            let pub_nullifier: Field = pub_in.nullifiers[next_spend_curr];
            check_spend(
                spend_selector,
                spend_commit,
                auth_spend_commit,
                auth.pub_key,
                pub_in.time_stamps.proof_expire_time_stamp,
                pub_in.roots,
                pub_nullifier,
            );
            next_spend_curr += 1;
        }
    }
    for j in 0..SWAPTOAD_MAX_SENDS {
        // --- new_commit check ---
        let new_commit: Field = auth.inputs[SWAPTOAD_ORDER_OFFSETS.new_commits + j];
        if (new_commit != 0x00) {
            let auth_message: Field = auth.inputs[SWAPTOAD_ORDER_OFFSETS.message_hashes + j];
            let pub_message: Field = pub_in.message_hashes[next_new_curr];
            let pub_commit: Field = pub_in.new_commit_hashes[next_new_curr];
            let unshield_asset_id: Field = pub_in.unshielding_commits[next_new_curr].asset_id;
            check_new(
                new_commit,
                auth_message,
                pub_message,
                pub_commit,
                unshield_asset_id,
            );
            next_new_curr += 1;
        }
    }
    (next_spend_curr, next_new_curr)
}

pub fn swaptoad<let DEPTH: u32, let SPENDS: u32, let SENDS: u32, let AUTH_HASH_SIZE: u32>(
    pub_in: PubInputs<SPENDS, SENDS>,
    priv_in: PrivInputs<DEPTH, SPENDS, SENDS, AUTH_HASH_SIZE>,
    circ_in: CircuitCompInputs<SPENDS>,
) {
    // this function verifies more then 1 swaptoad trade
    // in essence the maker signs:
    // "commit_hashes I authorize to spend" (what he sells)
    // and "commit_hashes I need to be created in return" (his payment (+ potential change))
    // then the gap in the accounting can be spend by taker anyway they like for example.
    // So 2 trades should never read the same hash at the same slot
    // on new commits, that means filling 2 trades with 1 payment, theft
    // on spend commits, that means missing one spend, unfillable trade
    let mut next_new_curr: u32 = SWAPTOAD_FIRST_MAKER_NEW_COMMIT_SLOT;
    let mut next_spend_curr: u32 = 0;
    for i in 0..MAX_TOAD_SWAPS {
        let auth: AuthInputs<AUTH_HASH_SIZE> = priv_in.auths[i];
        if (circ_in.auth_selectors[i] == SWAP_TOAD_SELECTOR) {
            check_sig(auth, pub_in.time_stamps.proof_expire_time_stamp);
            let (spend, new) = check_commits(
                priv_in,
                pub_in,
                circ_in,
                auth,
                next_spend_curr,
                next_new_curr,
            );
            next_spend_curr = spend;
            next_new_curr = new;
        }
    }
    // check left overs, since next_spend_curr might not cover all spend commits
    for i in 0..SPENDS {
        if (i >= next_spend_curr) {
            assert(
                priv_in.spend_selectors[i] != SWAP_TOAD_SELECTOR,
                "Can't have spend commitments left marked with SWAPTOAD spend selector, that no swaptoad auth sig actually spends",
            );
        }
    }
}
