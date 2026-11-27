use crate::lib::{
    constants::{CIRCUIT_COMP_STORAGE_SIZE, GIGA_RANGE_PACKS, GIGA_RANGES_PER_PACK, MAX_AUTH_SIGS},
    merkle::LeafAndIndexInclusionProof,
};

// --------------main inputs -------------------------
pub struct PrivInputs<let DEPTH: u32, let SPENDS: u32, let SENDS: u32, let AUTH_HASH_SIZE: u32> {
    pub new_commits: [CommitRecipientData; SENDS],
    pub real_new_commits: u32,
    // proof
    pub spend_commits: [CommitSpendProof<DEPTH>; SPENDS], // to proof owner owns things
    pub real_spend_commits: u32, // might want to only consume 1 for example
    //signed_data: PrivateSignedData, // get rid of this. Just sign hash of all new_commits + spend_commits
    // bad actors can't use the signature to steal funds or nullify shit you didn't intend to nullify
    // add public_hash and withdraw address, contract calls, or abstracted accounts calls are now also solid
    // dont need timestamps, these are only used as source of truth not intent, same with root data
    // secret owner data
    pub owner: OwnerInputs,
    pub auths: [AuthInputs<AUTH_HASH_SIZE>; MAX_AUTH_SIGS],
    pub real_auths: u32,
    pub spend_selectors: [Field; SPENDS],
}
// -----------------------------

// ---------- PrivInputs ------------------
pub struct CommitRecipientData {
    pub shared_nonce: Field,
    pub asset_id: Field,
    pub amount: Field,
    pub pre_commit_hash: Field,
}

pub struct CommitSpendProof<let MAX_DEPTH: u32> {
    pub commit: PrivInCommitData,
    pub local_proof: LeafAndIndexInclusionProof<MAX_DEPTH>,
    pub giga_proof: LeafAndIndexInclusionProof<MAX_DEPTH>,
    pub local_edge_index: Field,
}

pub struct OwnerInputs {
    pub pub_key: PubKey,
    pub nullifier_secret: Field,
    pub signature: Signature,
}

pub struct AuthInputs<let AUTH_INPUTS_SIZE: u32> {
    pub pub_key: PubKey,
    pub signature: Signature,
    pub inputs: [Field; AUTH_INPUTS_SIZE],
}
// --------------------------------------------

//------------OwnerInputs/AuthInputs----------------
#[derive(Eq)]
pub struct PubKey {
    pub x: Field,
    pub y: Field,
}

pub struct Signature {
    pub x: Field,
    pub y: Field,
    pub scalar: Field,
}
//---------------------------------------


// ---------CommitSpendProof-------------------
pub struct PrivInCommitData {
    // owner_hash is not an input. proof_root_of_commits hashes it from this one + current_giga_index
    pub owner_keys_hash: Field,
    pub shared_nonce: Field,
    // asset_id: Field,
    pub amount: Field,
    pub wrapper_id: Field,

    pub circuit_comp: CircuitCompProofData,
    pub giga: GigaProofData
}
//----------------------------

//---------PrivInCommitData-------------
pub struct CircuitCompProofData {
    pub selector: Field,
    pub storage: [Field; CIRCUIT_COMP_STORAGE_SIZE],
}

pub struct GigaProofData {
    pub packed_ranges: [Field; GIGA_RANGE_PACKS],
    // hints, see check_giga_ranges: which pack has the range with the giga index this commitment was inserted at,
    // that pack unpacked, and which range in it
    pub pack_index: u32,
    pub ranges: [GigaIndexRange; GIGA_RANGES_PER_PACK],
    pub range_index: u32,
}
//----------------------------


// ---- GigaProofData ------------
// first and last are both included. Unused is first > last, like (1, 0)
pub struct GigaIndexRange {
    pub first: Field,
    pub last: Field,
}
// ------------------------------
