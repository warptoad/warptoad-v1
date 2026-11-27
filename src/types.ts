import type { ContractReturnType } from "@nomicfoundation/hardhat-viem/types";
import type { WARPTOAD_CONTRACT_NAME } from "./config.js";
import type { CircuitCompAuthSigInputs, CircuitCompStorage, PubKey, SendsFields, SpendsFields } from "./hashing.js";

export type WarptoadContract = ContractReturnType<typeof WARPTOAD_CONTRACT_NAME>;
export type WrapperFactoryContract = ContractReturnType<"WrapperFactory">;
export type WrapperERC20Contract = ContractReturnType<"WrapperERC20">;
export type ChainConfigContract = ContractReturnType<"ChainConfig">;

/**
 * the preimage of a note's `assetId`, see `hashAssetId` in hashing.ts and assets.ts. A wallet needs it to spend,
 * the blob only carries the hash. `resolveAsset` in assets.ts gets it back from the contracts
 */
export type Asset = { packedGigaRanges0: bigint; packedGigaRanges1: bigint; wrapperId: bigint };

/** giga indexes an asset trusts commitments from, `first` and `last` included. See `packGigaRanges` in hashing.ts */
export type GigaIndexRange = { first: bigint; last: bigint };

// ------ what a wallet keeps ------

/** everything that goes into a commitment, minus the owner's secrets. Sender and recipient both know this */
export type Note = {
    ownerHash: bigint;
    sharedNonce: bigint;
    assetId: bigint;
    amount: bigint;
    /** defaults to JOIN_SPLIT_SELECTOR */
    circuitCompSelector?: bigint;
    /** defaults to CIRCUIT_COMP_STORAGE_EMPTY */
    circuitCompStorage?: CircuitCompStorage;
};

/**
 * a note with its owner hash and nonce kept behind the pre commitment hash. It is all the circuit reads from a
 * recipient slot, so it is all someone else needs to make the note for you: a swaptoad maker hands these to the taker
 */
export type SealedNote = { preCommitmentHash: bigint; assetId: bigint; amount: bigint };

// ------ mirrors of the structs in circuits/src/types/private_inputs.nr and public_inputs.nr ------
// snake_case on purpose: these are handed to noir_js as is

/** `LeafAndIndexInclusionProof`: one sibling per level, 0 at hoisted levels, padded to MAX_TREE_DEPTH */
export type MerkleProofInput = { index: bigint; siblings: bigint[] };

export type SignatureInput = { x: bigint; y: bigint; scalar: bigint };

/** `CircuitCompProofData`: which circuit component the note is for, and what it stored in it */
export type CircuitCompProofDataInput = { selector: bigint; storage: bigint[] };

/**
 * `GigaProofData`: the preimage of the note's asset_id together with `wrapper_id`, plus hints. A spend only needs the
 * one range that holds the giga index its leaf was inserted at, so the circuit only unpacks the pack with that range:
 * `ranges` are the GIGA_RANGES_PER_PACK ranges of `packed_ranges[pack_index]` and `ranges[range_index]` is the one.
 * Both indexes are u32 in the circuit, so numbers
 */
export type GigaProofDataInput = {
    /** the 2 packs of giga index ranges, see `packGigaRanges` */
    packed_ranges: bigint[];
    pack_index: number;
    ranges: GigaIndexRange[];
    range_index: number;
};

/**
 * `PrivInCommitData`: a note being spent. No owner hash and no asset id, the circuit hashes both: the owner hash from
 * `owner_keys_hash` and the giga index of the chain the spend is on, the asset id from `giga.packed_ranges` and
 * `wrapper_id`
 */
export type CommitmentProofDataInput = {
    /** `hashOwnerKeys` of the note's owner, whoever spends it */
    owner_keys_hash: bigint;
    shared_nonce: bigint;
    amount: bigint;
    wrapper_id: bigint;
    circuit_comp: CircuitCompProofDataInput;
    giga: GigaProofDataInput;
};

/** `CommitSpendProof` */
export type CommitmentSpendProofInput = {
    commit: CommitmentProofDataInput;
    local_proof: MerkleProofInput;
    giga_proof: MerkleProofInput;
    local_edge_index: bigint;
};

/** `CommitRecipientData`: a new note. The leaf is hashed from `pre_commit_hash`, `asset_id` and `amount`, fakes only read the nonce */
export type CommitmentRecipientDataInput = {
    shared_nonce: bigint;
    asset_id: bigint;
    amount: bigint;
    pre_commit_hash: bigint;
};

export type UnshieldingCommitmentInput = {
    recipient: bigint;
    amount: bigint;
    /** preimage of `asset_id`, public so the contract compares it with the wrapper factory's instead of hashing */
    packed_giga_ranges_0: bigint;
    packed_giga_ranges_1: bigint;
    asset_id: bigint;
    wrapper_id: bigint;
};

export type PubRootsAndIndexesInput = {
    local_root: bigint;
    local_edge_index: bigint;
    giga_root: bigint;
    giga_edge_index: bigint;
    current_giga_index: bigint;
};

export type TimeStampsInput = { proof_expire_time_stamp: bigint; historic_time_stamp: bigint };

export type PubInputs = {
    roots: PubRootsAndIndexesInput;
    time_stamps: TimeStampsInput;
    public_hash: bigint;
    /** one per message, the contract recomputes them. See `hashMessages` in messages.ts */
    message_hashes: SendsFields;
    /** MAX_SENDS long, like `new_commit_hashes` */
    unshielding_commits: UnshieldingCommitmentInput[];
    nullifiers: SpendsFields;
    new_commit_hashes: SendsFields;
};

export type OwnerInputs = { pub_key: PubKey; nullifier_secret: bigint; signature: SignatureInput };

export type AuthInputs = { pub_key: PubKey; signature: SignatureInput; inputs: CircuitCompAuthSigInputs };

export type PrivInputs = {
    /** MAX_SENDS long */
    new_commits: CommitmentRecipientDataInput[];
    /** u32 in the circuit, so a number */
    real_new_commits: number;
    /** MAX_SPENDS long */
    spend_commits: CommitmentSpendProofInput[];
    /** u32 in the circuit, so a number */
    real_spend_commits: number;
    owner: OwnerInputs;
    /** always MAX_AUTH_SIGS long, see `padAuths` in proving.ts. Only the first `real_auths` are verified, and all of those have to be valid */
    auths: AuthInputs[];
    /** u32 in the circuit, so a number */
    real_auths: number;
    /** which circuit component checks spend slot i: JOIN_SPLIT_SELECTOR or SWAP_TOAD_SELECTOR, fake slots included */
    spend_selectors: SpendsFields;
};

/** the two arguments of `main` */
export type CircuitInputs = { pub_in: PubInputs; priv_in: PrivInputs };
