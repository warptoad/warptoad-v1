mod circuit_components;
mod lib;
mod types;

use crate::circuit_components::{join_split::join_split, swaptoad::swaptoad};
use crate::lib::{
    check_accounting::check_accounting,
    constants::{
        CIRCUIT_COMP_AUTH_SIZE, CIRCUIT_SIZE, GIGA_INDEX_BITS, GIGA_INDEX_SHIFT, GIGA_RANGE_PACKS,
        GIGA_RANGES_PER_PACK, JOIN_SPLIT_SELECTOR, MAX_TREE_DEPTH, SWAP_TOAD_SELECTOR,
    },
    hashing::{
        hash_asset_id, hash_circuit_component_auth_sig, hash_circuit_component_storage,
        hash_commitment, hash_fake_commitment, hash_fake_nullifier, hash_giga_leaf, hash_owner,
        hash_owner_keys, hash_pre_commitment,
    },
    merkle::{leaf_and_index_to_root, LeafAndIndexInclusionProof},
};
use crate::types::{
    internal::{CircuitCompInputs, ProvenCommitLeaf},
    private_inputs::{
        CommitRecipientData, CommitSpendProof, GigaIndexRange, PrivInputs, PubKey, Signature,
    },
    public_inputs::{PubInputs, UnshieldingCommit},
};
use eddsa::eddsa_verify;
use poseidon::poseidon::PoseidonHasher;

fn proof_local_root_to_giga_root<let MAX_DEPTH: u32>(
    proof: LeafAndIndexInclusionProof<MAX_DEPTH>,
    local_root: Field,
    local_edge_index: Field,
    giga_edge_index: Field,
) -> Field {
    let giga_leaf: Field = hash_giga_leaf(local_root, local_edge_index);
    leaf_and_index_to_root(proof, giga_leaf, giga_edge_index)
}

// packs 3 ranges the way they sit inside one of the 2 packs of the asset_id, see GIGA_INDEX_BITS in constants.nr
// @WARNING every first and last gets range constrained to GIGA_INDEX_BITS here. Without that 2 different sets of
// ranges can pack into the same Field, and then the pack says nothing about which ranges it trusts!
fn pack_giga_ranges(ranges: [GigaIndexRange; GIGA_RANGES_PER_PACK]) -> Field {
    let mut packed: Field = 0;
    let mut shift: Field = 1;
    for i in 0..GIGA_RANGES_PER_PACK {
        ranges[i].first.assert_max_bit_size::<GIGA_INDEX_BITS>();
        ranges[i].last.assert_max_bit_size::<GIGA_INDEX_BITS>();
        packed += ranges[i].first * shift;
        shift *= GIGA_INDEX_SHIFT;
        packed += ranges[i].last * shift;
        shift *= GIGA_INDEX_SHIFT;
    }
    packed
}

// giga_index has to be inside one of the ranges of the asset_id, first and last included
// a spend only reads 1 range. So the prover only unpacks the pack that has it: `ranges` are the 3 ranges of
// packed_giga_ranges[pack_index], and ranges[range_index] is the one giga_index is in.
// The other pack goes into the asset_id hash as is, nobody looks inside
// way cheaper then Field.lt: everything is GIGA_INDEX_BITS so the casts to u64 are free
fn check_giga_ranges(
    packed_giga_ranges: [Field; GIGA_RANGE_PACKS],
    pack_index: u32,
    ranges: [GigaIndexRange; GIGA_RANGES_PER_PACK],
    range_index: u32,
    giga_index: Field,
) {
    assert(
        pack_index < GIGA_RANGE_PACKS,
        "giga_pack_index does not point at one of the packs of giga index ranges",
    );
    // constraint the unpacked range is part of packed_giga_ranges
    assert(
        pack_giga_ranges(ranges) == packed_giga_ranges[pack_index],
        "giga_ranges are not the ranges packed in packed_giga_ranges[giga_pack_index]",
    );
    assert(
        range_index < GIGA_RANGES_PER_PACK,
        "giga_range_index does not point at one of the giga index ranges",
    );
    let range: GigaIndexRange = ranges[range_index];
    // they are GIGA_INDEX_BITS already, see pack_giga_ranges. But the compiler lost track of that at the runtime index above
    // and then the casts below are not free anymore
    range.first.assert_max_bit_size::<GIGA_INDEX_BITS>();
    range.last.assert_max_bit_size::<GIGA_INDEX_BITS>();
    giga_index.assert_max_bit_size::<GIGA_INDEX_BITS>();
    let index: u64 = giga_index as u64;
    assert(
        ((range.first as u64) <= index) & (index <= (range.last as u64)),
        "giga index is not in the giga index range that giga_range_index points at",
    );
}

fn proof_root_of_commitments<let MAX_DEPTH: u32, let SIZE: u32>(
    spend_commitments: [CommitSpendProof<MAX_DEPTH>; SIZE],
    local_root: Field,
    local_edge_index: Field,
    giga_edge_index: Field,
    current_giga_index: Field,
    actual_amount_spend_commitments: u32,
) -> [ProvenCommitLeaf; SIZE] {
    let mut proven_commitments: [ProvenCommitLeaf; SIZE] = std::mem::zeroed();
    for index in 0..SIZE {
        let spend_commitment: CommitSpendProof<MAX_DEPTH> = spend_commitments[index];
        if (index < actual_amount_spend_commitments) {
            proven_commitments[index].circuit_comp.hash =
                hash_circuit_component_storage(spend_commitment.commit.circuit_comp.storage);
            let pre_commitment_hash: Field = hash_pre_commitment(
                spend_commitment.commit.owner.hash,
                spend_commitment.commit.shared_nonce,
                spend_commitment.commit.circuit_comp.selector,
                proven_commitments[index].circuit_comp.hash,
            );
            let asset_id: Field = hash_asset_id(
                spend_commitment.commit.giga.packed_ranges[0],
                spend_commitment.commit.giga.packed_ranges[1],
                spend_commitment.commit.wrapper_id,
            );
            proven_commitments[index].commit.hash = hash_commitment(
                pre_commitment_hash,
                asset_id,
                spend_commitment.commit.amount,
            );
            proven_commitments[index].local.root = leaf_and_index_to_root(
                spend_commitment.local_proof,
                proven_commitments[index].commit.hash,
                // we trust local_edge_index for. Then verify it is the one from pub inputs if local_root==proven.local_root
                // or we verify it by following the giga_proof
                spend_commitment.local_edge_index,
            );

            // hash_asset_id below takes exactly 2 packs. With more packs the extra ones would not be in the asset_id
            // and a prover can put any range they want in there. So no bumping GIGA_RANGE_PACKS without fixing the hash!
            std::static_assert(
                GIGA_RANGE_PACKS == 2,
                "hash_asset_id takes exactly 2 packs of giga ranges",
            );
            // this handles the fact that giga tree is now permissionless
            // this blocks bad actors exploiting a infinite mint bug, where they could just make a new giga_leaf
            // and put anything they want in there. Like asset_id of warptoadETH and then set the amount to way too much! :0
            // They can still do that, but the circuit will never treat it as spendable since that asset_id also needs
            // the giga index ranges set by the wrapper factory.
            // And the wrapper factory only trust it's own ranges of indexes. Where only wrapperFactory can update the leaf

            // this checks if proof is on same chain, in which case we skip giga_root checks
            if (proven_commitments[index].local.root == local_root) {
                // circuit components will get a 0x00 giga_root
                // proven_commitment.giga_root = 0x00;
                // no lying about the giga_index or local_edge_index used!
                proven_commitments[index].giga.index = current_giga_index;
                assert(
                    local_edge_index == spend_commitment.local_edge_index,
                    "local proof skipped giga_proof but the local_edge_index was not matching the one from public inputs",
                );
            } else {
                proven_commitments[index].giga.root = proof_local_root_to_giga_root(
                    spend_commitment.giga_proof,
                    proven_commitments[index].local.root,
                    spend_commitment.local_edge_index,
                    giga_edge_index,
                );
                proven_commitments[index].giga.index = spend_commitment.giga_proof.index;
            }
            check_giga_ranges(
                spend_commitment.commit.giga.packed_ranges,
                spend_commitment.commit.giga.pack_index,
                spend_commitment.commit.giga.ranges,
                spend_commitment.commit.giga.range_index,
                proven_commitments[index].giga.index,
            );
            proven_commitments[index].commit.amount = spend_commitment.commit.amount;
            proven_commitments[index].commit.asset_id = asset_id;
            proven_commitments[index].circuit_comp.storage =
                spend_commitment.commit.circuit_comp.storage;
            proven_commitments[index].circuit_comp.selector =
                spend_commitment.commit.circuit_comp.selector;
            proven_commitments[index].local.index = spend_commitment.local_proof.index;
            proven_commitments[index].commit.owner_hash = spend_commitment.commit.owner.hash
        } else {
            // it's a fake commitment so we make a fake_commitment hash
            // don't need this because this is not a commitment publicly inserted in the tree
            // proven_commitments[index].commitment_hash =
            //     hash_fake_commitment(spend_commitment.commitment.shared_nonce)
        }
        proven_commitments[index].commit.shared_nonce = spend_commitment.commit.shared_nonce;
        proven_commitments[index].unproven_owner_keys_hash =
            spend_commitment.commit.owner.keys_hash;
    }
    proven_commitments
}

fn check_root<let STRING_SIZE: u32>(
    commitment: ProvenCommitLeaf,
    local_root: Field,
    giga_root: Field,
    // just for debug
    commitment_name: str<STRING_SIZE>,
) {
    if commitment.giga.root == 0 {
        assert(
            commitment.local.root == local_root,
            f"commitment: {commitment_name} spend was local only but does not match local_root from public inputs",
        );
    } else {
        assert(
            commitment.giga.root == giga_root,
            f"commitment: {commitment_name} spend was *not* local and does not match giga_root from public inputs",
        );
    }
}

fn verify_signature(pub_key: PubKey, signature: Signature, sig_hash: Field) -> bool {
    eddsa_verify::<PoseidonHasher>(
        pub_key.x,
        pub_key.y,
        signature.scalar,
        signature.x,
        signature.y,
        sig_hash,
    )
}

fn lower_or_equal(a: Field, b: Field) -> bool {
    !b.lt(a)
}

// TODO remember to pad timestamps a bit, by just waiting a extra random amount of time. So not to finger print txs proof time
// TODO remember to domain separate fake nullifiers and commitments,
fn main(
    pub_in: pub PubInputs<CIRCUIT_SIZE>,
    priv_in: PrivInputs<MAX_TREE_DEPTH, CIRCUIT_SIZE, CIRCUIT_COMP_AUTH_SIZE>,
) {
    let owner_keys_hash: Field =
        hash_owner_keys(priv_in.owner.pub_key, priv_in.owner.nullifier_secret);
    let owner_hash: Field = hash_owner(owner_keys_hash, pub_in.roots.current_giga_index);
    // @warning: THESE COMMITMENTS ARE NOT VERIFIED, only that commitment+proof = root, but THAT ROOT CAN BE INVALID
    // the `circuit_component` functions below should check if those roots are valid!
    let spend_commitments_and_roots: [ProvenCommitLeaf; CIRCUIT_SIZE] =
        // local_root is passed here, ONLY TO SKIP giga_root proof checks. IT IS NOT VERIFIED
        proof_root_of_commitments(
            priv_in.spend_commitments,
            pub_in.roots.local_root,
            pub_in.roots.local_edge_index,
            pub_in.roots.giga_edge_index,
            pub_in.roots.current_giga_index,
            priv_in.actual_amount_spend_commitments,
        );

    // the contract hashes everything public the spender has to authorize into public_hash:
    // message hashes, unshielding commitments, nullifiers and recipient commitment hashes. See `Warptoad.formatPublicInputs`
    // the nullifiers stand in for the spend commitments, each real one is tied to its commitment by a circuit component
    // so signing that one field is enough. And a prover that is not the signer can't change any of it
    assert(
        verify_signature(
            priv_in.owner.pub_key,
            priv_in.owner.signature,
            pub_in.public_hash,
        ),
        "invalid spend signature",
    );

    if (priv_in.auth.pub_key.x != 0x00) {
        let auth_sig_hash: Field = hash_circuit_component_auth_sig(priv_in.auth.inputs);
        assert(
            verify_signature(priv_in.auth.pub_key, priv_in.auth.signature, auth_sig_hash),
            "invalid auth signature",
        );
    }
    // will accept anything when `priv_in.auth.pub_key.x == 0x00`, but is okay, then it's just a selector
    let auth_selector: Field = priv_in.auth.inputs[0];
    //
    //  @WARNING: the contract_circuits below needs to at least verify 3 things:
    //      -every root in `spend_commitments_and_roots`, all contain valid roots
    //      -signer, in `signer_owner_secrets` is allowed to nullify and spend these commitment
    //          ex in join_split, because they are in that commitments
    //          or in closing a swap, it is proven that counter party has access to the other locked funds
    //      -commitment being spend contains the expected: `circuit_component` domain separator
    //
    // Fuck any of that up and you quickly have INFINITE MINT BUGS or stolen funds
    //

    // first one pick what to spend from
    let circuit_comp_inputs: CircuitCompInputs<CIRCUIT_SIZE> = CircuitCompInputs {
        local_root: pub_in.roots.local_root,
        giga_root: pub_in.roots.giga_root,
        current_giga_index: pub_in.roots.current_giga_index,
        proof_expire_time_stamp: pub_in.time_stamps.proof_expire_time_stamp,
        historic_time_stamp: pub_in.time_stamps.historic_time_stamp,
        message_hashes: pub_in.message_hashes,
        public_hash: pub_in.public_hash,
        unshielding_commitments: pub_in.unshielding_commitments,
        nullifiers: pub_in.nullifiers,
        recipient_commitments_hashes: pub_in.recipient_commitments_hashes,
        recipient_commitments: priv_in.recipient_commitments,
        actual_amount_recipient_commitments: priv_in.actual_amount_recipient_commitments,
        spend_commitments_and_roots: spend_commitments_and_roots,
        actual_amount_spend_commitments: priv_in.actual_amount_spend_commitments,
        nullifier_secret: priv_in.owner.nullifier_secret,
        auth_sig_inputs: priv_in.auth.inputs,
        auth_sig_pubkey: priv_in.auth.pub_key,
        owner_keys_hash,
        owner_hash,
    };
    // --------------- circuit components ----------------
    // is okay, join_split takes over if auth_selector is set to anything unkown
    // assert(
    //     (auth_selector == SWAP_TOAD_SELECTOR) | (auth_selector == JOIN_SPLIT_SELECTOR),
    //     "unkown auth_selector",
    // );

    //
    for i in 0..CIRCUIT_SIZE {
        assert(
            (priv_in.spend_selectors[i] == SWAP_TOAD_SELECTOR)
                | (priv_in.spend_selectors[i] == JOIN_SPLIT_SELECTOR),
            "unkown spend_selector",
        );
    }
    join_split(circuit_comp_inputs, priv_in.spend_selectors, auth_selector);
    swaptoad(circuit_comp_inputs, priv_in.spend_selectors, auth_selector);
    // --------------- ------------------ ----------------
    // @WARNING CONTAINS UNCONSTRAINT CODE
    // TODO remove all unconstraint code and instead just put hints like that in the priv_inputs
    check_accounting(
        circuit_comp_inputs.recipient_commitments,
        // circuit components can modify this incase of minting / creating new asset_ids / if accounting already checked somehow
        // but caller needs to be forced to leave those recipient commitments last
        circuit_comp_inputs.actual_amount_recipient_commitments,
        circuit_comp_inputs.spend_commitments_and_roots,
        // no need to modify this one. Larger totals are harmless in anycase (AFAIK)
        // i dont see a circuit component reading a commitment and then that thing tripping up account somehow? Nah
        circuit_comp_inputs.actual_amount_spend_commitments,
    );

    // @WARNING every circuit component should either block unshield by doing assert(unshielding_commitment.asset_id == 0x00)
    // or correctly check accounting on these unshielding_commitments
    for i in 0..CIRCUIT_SIZE {
        let spend_commit: ProvenCommitLeaf = circuit_comp_inputs.spend_commitments_and_roots[i];
        let unshielding_commitment: UnshieldingCommit = pub_in.unshielding_commitments[i];
        let recipient_commitment: CommitRecipientData = priv_in.recipient_commitments[i];
        let commit_hash: Field = pub_in.recipient_commitments_hashes[i];
        let nullfier: Field = pub_in.nullifiers[i];

        if (i < priv_in.actual_amount_spend_commitments) {
            // if a unkown selector is used, then that spend is never checked and cause infinite mint
            assert(
                (spend_commit.circuit_comp.selector == JOIN_SPLIT_SELECTOR)
                    | (spend_commit.circuit_comp.selector == SWAP_TOAD_SELECTOR),
                "spend commitment has a unknown circuit_comp_selector",
            );
            // circuit components still customized this
            // TODO AT PER TX NULLIFIER BRANCH, do hashing here to save on constraints
        } else {
            assert(
                nullfier == hash_fake_nullifier(spend_commit.commit.shared_nonce),
                "fake commitment hash mismatch",
            );
        }

        // only non fakes can unshield so only those get the asserts of:
        // unshielding_commitment.thing == recipient_commitment.thing
        if (i < priv_in.actual_amount_recipient_commitments) {
            assert(
                pub_in.recipient_commitments_hashes[i]
                    == hash_commitment(
                        recipient_commitment.pre_commitment_hash,
                        recipient_commitment.asset_id,
                        recipient_commitment.amount,
                    ),
                "recipient_commitments_hashes misatch",
            );
            // now just check if pub inputs actually intent to unshield
            if (unshielding_commitment.asset_id != 0x00) {
                assert(
                    unshielding_commitment.asset_id == recipient_commitment.asset_id,
                    "unshielding_commitment asset_id mismatch",
                );
                assert(
                    unshielding_commitment.amount == recipient_commitment.amount,
                    "unshielding_commitment amount mismatch",
                );
                // the contract no longer hashes the asset_id itself. It only checks that these 3 are the ones the
                // wrapper factory returned. So without this assert you can unshield from any wrapper you want!
                assert(
                    unshielding_commitment.asset_id
                        == hash_asset_id(
                            unshielding_commitment.packed_giga_ranges_0,
                            unshielding_commitment.packed_giga_ranges_1,
                            unshielding_commitment.wrapper_id,
                        ),
                    "unshielding_commitment asset_id does not match its packed_giga_ranges and wrapper_id",
                );
            }
        } else {
            // fake is fake, no fake commitments unshielding into real money!!
            assert(unshielding_commitment.asset_id == 0x00, "fake slot cannot unshield");
            // fake is still fake!! so let's make sure we never mix that up for the commitment hash and nullifier!!
            // TODO his hash operation can be optimized so it shares a operation with a real hash, just constrain different inputs to distinguish it from a fake
            assert(
                commit_hash == hash_fake_commitment(recipient_commitment.shared_nonce),
                "fake commitment hash mismatch",
            );
        }
    }
}
