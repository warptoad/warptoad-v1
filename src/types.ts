import type { ContractReturnType } from "@nomicfoundation/hardhat-viem/types";
import type { WARPTOAD_CONTRACT_NAME } from "./config.js";
import type { CircuitCompAuthSigInputs, CircuitCompStorage, CircuitSizeFields, PubKey } from "./hashing.js";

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

// ------ mirrors of the structs in circuits/src/main.nr ------
// snake_case on purpose: these are handed to noir_js as is

/** `LeafAndIndexInclusionProof`: one sibling per level, 0 at hoisted levels, padded to MAX_TREE_DEPTH */
export type MerkleProofInput = { index: bigint; siblings: bigint[] };

export type SignatureInput = { x: bigint; y: bigint; scalar: bigint };

export type CommitmentProofDataInput = {
    owner_hash: bigint;
    shared_nonce: bigint;
    circuit_comp_selector: bigint;
    circuit_comp_storage: bigint[];
    asset_id: bigint;
    amount: bigint;
    /** preimage of `asset_id` together with `wrapper_id`: the 2 packs of giga index ranges, see `packGigaRanges` */
    packed_giga_ranges: bigint[];
    /**
     * hints. A spend only needs the one range that holds the giga index its leaf was inserted at, so the circuit only
     * unpacks the pack with that range: `giga_ranges` are the GIGA_RANGES_PER_PACK ranges of
     * `packed_giga_ranges[giga_pack_index]` and `giga_ranges[giga_range_index]` is the one. Both indexes are u32 in
     * the circuit, so numbers
     */
    giga_pack_index: number;
    giga_ranges: GigaIndexRange[];
    giga_range_index: number;
    wrapper_id: bigint;
    /** `hashOwnerKeys` of the note's owner. Only read when swaptoad spends the note for its owner, 0 otherwise */
    owner_keys_hash: bigint;
};

export type CommitmentSpendProofInput = {
    commitment: CommitmentProofDataInput;
    local_proof: MerkleProofInput;
    giga_proof: MerkleProofInput;
    local_edge_index: bigint;
};

export type CommitmentRecipientDataInput = {
    owner_hash: bigint;
    shared_nonce: bigint;
    circuit_comp_selector: bigint;
    circuit_comp_input: bigint[];
    asset_id: bigint;
    amount: bigint;
    /** the leaf is hashed from this directly, join_split never checks it against the fields above */
    pre_commitment_hash: bigint;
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
    message_hashes: CircuitSizeFields;
    unshielding_commitments: UnshieldingCommitmentInput[];
    nullifiers: CircuitSizeFields;
    recipient_commitments_hashes: CircuitSizeFields;
};

export type OwnerInputs = { pub_key: PubKey; nullifier_secret: bigint; signature: SignatureInput };

export type AuthInputs = { pub_key: PubKey; signature: SignatureInput; inputs: CircuitCompAuthSigInputs };

export type PrivInputs = {
    recipient_commitments: CommitmentRecipientDataInput[];
    /** u32 in the circuit, so a number */
    actual_amount_recipient_commitments: number;
    spend_commitments: CommitmentSpendProofInput[];
    /** u32 in the circuit, so a number */
    actual_amount_spend_commitments: number;
    owner: OwnerInputs;
    auth: AuthInputs;
    /** which circuit component checks spend slot i: JOIN_SPLIT_SELECTOR or SWAP_TOAD_SELECTOR, fake slots included */
    spend_selectors: CircuitSizeFields;
};

/** the two arguments of `main` */
export type CircuitInputs = { pub_in: PubInputs; priv_in: PrivInputs };
