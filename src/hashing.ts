/**
 * TypeScript mirror of `circuits/src/hashing.nr`.
 *
 * Every function takes a single named-argument object so call sites can't
 * silently swap two `bigint`s.
 *
 * `@zkpassport/poseidon2` is the same Poseidon2 instance as noir-lang/poseidon
 * (bn254, t=4). Verified against `Poseidon2::hash` for input sizes 2/3/4/6/9.
 */
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { encodeAbiParameters, keccak256, type Hex } from "viem";
import { FAKE_COMMITMENT_DOMAIN, FAKE_NULLIFIER_DOMAIN, GIGA_INDEX_BITS, GIGA_RANGE_PACKS, GIGA_RANGES_PER_PACK, GIGA_RANGES_SIZE } from "./constants.js";
import type { GigaIndexRange, UnshieldingCommitmentInput } from "./types.js";

/** mirror of `Warptoad.keccak31Byte`: keccak with the last byte dropped, so it fits in a 254 bit field */
export function keccak31Byte(data: Hex): bigint {
    return BigInt(keccak256(data)) >> 8n;
}

/** ascii "GIGA_LEAF", right-aligned in 32 bytes (defined in hashing.nr, not constants.nr) */
export const GIGA_LEAF_DOMAIN =
    0x0000000000000000000000000000000000000000000000474947415f4c454146n;

export type PubKey = { x: bigint; y: bigint };

/** `[Field; CIRCUIT_COMP_STORAGE_SIZE]` */
export type CircuitCompStorage = bigint[];
/** `[Field; CIRCUIT_COMP_AUTH_SIZE]`, see `authSigInputs` in proving.ts to pad a shorter list */
export type CircuitCompAuthSigInputs = bigint[];
/** `[Field; MAX_SPENDS]`: nullifiers and spend selectors */
export type SpendsFields = [bigint, bigint, bigint, bigint];
/** `[Field; MAX_SENDS]`: new note hashes and message hashes */
export type SendsFields = [bigint, bigint, bigint, bigint, bigint, bigint];

/** `hash_giga_leaf`: Poseidon2([local_root, local_edge_index, GIGA_LEAF_DOMAIN]) */
export function hashGigaLeaf({
    localRoot,
    localEdgeIndex,
}: {
    localRoot: bigint;
    localEdgeIndex: bigint;
}): bigint {
    return poseidon2Hash([localRoot, localEdgeIndex, GIGA_LEAF_DOMAIN]);
}

/** `hash_commitment`: Poseidon2([pre_commitment_hash, asset_id, amount]) */
export function hashCommitment({
    preCommitmentHash,
    assetId,
    amount,
}: {
    preCommitmentHash: bigint;
    assetId: bigint;
    amount: bigint;
}): bigint {
    return poseidon2Hash([preCommitmentHash, assetId, amount]);
}

/** `hash_circuit_component_storage`: Poseidon2(circuit_comp_storage) over CIRCUIT_COMP_STORAGE_SIZE fields */
export function hashCircuitComponentStorage({
    circuitCompStorage,
}: {
    circuitCompStorage: CircuitCompStorage;
}): bigint {
    return poseidon2Hash(circuitCompStorage);
}

/** `hash_circuit_component_auth_sig`: Poseidon2(auth_sig_inputs) over CIRCUIT_COMP_AUTH_SIZE fields */
export function hashCircuitComponentAuthSig({
    authSigInputs,
}: {
    authSigInputs: CircuitCompAuthSigInputs;
}): bigint {
    return poseidon2Hash(authSigInputs);
}

/** `hash_pre_commitment`: Poseidon2([owner_hash, shared_nonce, circuit_comp_selector, circuit_comp_storage_hash]) */
export function hashPreCommitment({
    ownerHash,
    sharedNonce,
    circuitCompSelector,
    circuitCompStorageHash,
}: {
    ownerHash: bigint;
    sharedNonce: bigint;
    circuitCompSelector: bigint;
    circuitCompStorageHash: bigint;
}): bigint {
    return poseidon2Hash([ownerHash, sharedNonce, circuitCompSelector, circuitCompStorageHash]);
}

/**
 * `hash_owner_keys`: Poseidon2([spend_pub_key.x, spend_pub_key.y, nullifier_secret])
 *
 * The chain independent half of an owner hash. Telling someone this reveals which giga index every
 * owner hash of yours is on, so only share it when that is fine
 */
export function hashOwnerKeys({ spendPubKey, nullifierSecret }: { spendPubKey: PubKey; nullifierSecret: bigint }): bigint {
    return poseidon2Hash([spendPubKey.x, spendPubKey.y, nullifierSecret]);
}

/** `hash_owner`: Poseidon2([owner_keys_hash, giga_index]), the giga index of the chain the owner spends on */
export function hashOwner({ ownerKeysHash, gigaIndex }: { ownerKeysHash: bigint; gigaIndex: bigint }): bigint {
    return poseidon2Hash([ownerKeysHash, gigaIndex]);
}

/**
 * `hash_shared_nonce_swaptoad`: Poseidon2([shared_nullifier_secret, commitment_type])
 *
 * On a fill the taker builds the maker's two notes, so their nonces are derived from the lock's shared secret:
 * type 0 is the note the maker gets paid in, type 1 is the maker's change
 */
export function hashSharedNonceSwaptoad({
    sharedNullifierSecret,
    commitmentType,
}: {
    sharedNullifierSecret: bigint;
    commitmentType: bigint;
}): bigint {
    return poseidon2Hash([sharedNullifierSecret, commitmentType]);
}

/**
 * the circuit's `public_hash`, the way `Warptoad.formatPublicInputs` computes it:
 * keccak31Byte(abi.encode(proof expire time stamp, message hashes, unshielding commitments, nullifiers, recipient commitment hashes)).
 *
 * It is everything public a spender has to authorize, and what the spend signature is made over: the circuit checks
 * the signature against this one field. The nullifiers stand in for the notes being spent, fake slots included. The
 * time stamp is in there so the signature stops working when the proof would
 */
export function hashPublic({
    proofExpireTimeStamp,
    messageHashes,
    unshieldingCommitments,
    nullifiers,
    recipientCommitmentHashes,
}: {
    proofExpireTimeStamp: bigint;
    /** all of them, also the ones past MAX_SENDS that are not in the circuit's `message_hashes` */
    messageHashes: bigint[];
    unshieldingCommitments: UnshieldingCommitmentInput[];
    nullifiers: SpendsFields;
    recipientCommitmentHashes: SendsFields;
}): bigint {
    return keccak31Byte(
        encodeAbiParameters(
            [
                { type: "uint256" },
                { type: "uint256[]" },
                {
                    type: "tuple[]",
                    components: [{ type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }],
                },
                { type: "uint256[]" },
                { type: "uint256[]" },
            ],
            [
                proofExpireTimeStamp,
                messageHashes,
                unshieldingCommitments.map(function (u) {
                    return [u.recipient, u.amount, u.packed_giga_ranges_0, u.packed_giga_ranges_1, u.asset_id, u.wrapper_id] as const;
                }),
                nullifiers,
                recipientCommitmentHashes,
            ],
        ),
    );
}

/**
 * `hash_asset_id`: Poseidon2([packed_giga_ranges_0, packed_giga_ranges_1, wrapper_id]), mirrored in `Warptoad.shield`.
 * The packs are the giga leaves the wrapper factory trusts, see `packGigaRanges`. `wrapperId` is
 * keccak31Byte(factory, wrapperAssetHash), see assets.ts. Spending a note needs this preimage, not just the hash
 */
export function hashAssetId({
    packedGigaRanges0,
    packedGigaRanges1,
    wrapperId,
}: {
    packedGigaRanges0: bigint;
    packedGigaRanges1: bigint;
    wrapperId: bigint;
}): bigint {
    return poseidon2Hash([packedGigaRanges0, packedGigaRanges1, wrapperId]);
}

/** a range no giga index is in: first > last. Not (0, 0), that one allows giga index 0 */
export const UNUSED_GIGA_RANGE: GigaIndexRange = Object.freeze({ first: 1n, last: 0n });

/**
 * `pack_giga_ranges`: up to GIGA_RANGES_SIZE ranges into the 2 fields that go in an assetId, missing ones are filled
 * with `UNUSED_GIGA_RANGE`. A pack is 3 ranges, each a first and a last giga index of GIGA_INDEX_BITS, the first
 * range in the lowest bits:
 *
 *   | first_0 | last_0 | first_1 | last_1 | first_2 | last_2 |    <- first_0 is the lowest 40 bits
 */
export function packGigaRanges(ranges: GigaIndexRange[]): [bigint, bigint] {
    if (ranges.length > GIGA_RANGES_SIZE) throw new Error(`${ranges.length} giga index ranges, an assetId takes ${GIGA_RANGES_SIZE}`);
    const padded = [...ranges, ...new Array<GigaIndexRange>(GIGA_RANGES_SIZE - ranges.length).fill(UNUSED_GIGA_RANGE)];
    const packs: bigint[] = [];
    for (let pack = 0; pack < GIGA_RANGE_PACKS; pack++) {
        let packed = 0n;
        for (let i = 0; i < GIGA_RANGES_PER_PACK; i++) {
            const { first, last } = padded[pack * GIGA_RANGES_PER_PACK + i];
            for (const index of [first, last]) {
                if (index < 0n || index >> BigInt(GIGA_INDEX_BITS) !== 0n) throw new Error(`giga index ${index} does not fit in ${GIGA_INDEX_BITS} bits`);
            }
            packed |= first << BigInt(2 * i * GIGA_INDEX_BITS);
            packed |= last << BigInt((2 * i + 1) * GIGA_INDEX_BITS);
        }
        packs.push(packed);
    }
    return [packs[0], packs[1]];
}

/**
 * `packGigaRanges` backwards, always GIGA_RANGES_SIZE ranges. Throws on a pack with bits above its 6 numbers set:
 * the circuit can never produce that pack, so an asset with it can't be spent
 */
export function unpackGigaRanges({ packedGigaRanges0, packedGigaRanges1 }: { packedGigaRanges0: bigint; packedGigaRanges1: bigint }): GigaIndexRange[] {
    const mask = (1n << BigInt(GIGA_INDEX_BITS)) - 1n;
    const ranges: GigaIndexRange[] = [];
    for (const packed of [packedGigaRanges0, packedGigaRanges1]) {
        if (packed >> BigInt(2 * GIGA_RANGES_PER_PACK * GIGA_INDEX_BITS) !== 0n) throw new Error(`packed giga ranges ${packed} have bits set above the ${GIGA_RANGES_PER_PACK} ranges`);
        for (let i = 0; i < GIGA_RANGES_PER_PACK; i++) {
            ranges.push({
                first: (packed >> BigInt(2 * i * GIGA_INDEX_BITS)) & mask,
                last: (packed >> BigInt((2 * i + 1) * GIGA_INDEX_BITS)) & mask,
            });
        }
    }
    return ranges;
}

/**
 * which of an asset's ranges holds `gigaIndex`, -1 if none does. This is the `giga_range_index` hint a spend gives the
 * circuit, see `check_giga_ranges`
 */
export function gigaRangeIndexOf(asset: { packedGigaRanges0: bigint; packedGigaRanges1: bigint }, gigaIndex: bigint): number {
    return unpackGigaRanges(asset).findIndex(function (r) {
        return r.first <= gigaIndex && gigaIndex <= r.last;
    });
}

/** is `gigaIndex` in one of the ranges an asset trusts */
export function isInGigaRanges(asset: { packedGigaRanges0: bigint; packedGigaRanges1: bigint }, gigaIndex: bigint): boolean {
    return gigaRangeIndexOf(asset, gigaIndex) !== -1;
}

/**
 * `hash_nullifier`: Poseidon2([nullifier_secret, shared_nonce, giga_leaf_index, local_leaf_index, owner_keys_hash])
 *
 * `nullifierSecret` is the owner's for a join_split note. A swaptoad note has one of its own in its storage, see
 * `SWAPTOAD_STORAGE_OFFSETS` in circuits/src/circuit_components/swaptoad.nr, so a fill and the owner's cancel give the same nullifier
 *
 * `ownerKeysHash` is always the `hashOwnerKeys` of the note's owner, also when a taker fills a swaptoad note. It ties
 * the nullifier to the owner's spend key, the nullifier secret alone is not enough to make it
 */
export function hashNullifier({
    nullifierSecret,
    sharedNonce,
    gigaLeafIndex,
    localLeafIndex,
    ownerKeysHash,
}: {
    nullifierSecret: bigint;
    sharedNonce: bigint;
    gigaLeafIndex: bigint;
    localLeafIndex: bigint;
    ownerKeysHash: bigint;
}): bigint {
    return poseidon2Hash([nullifierSecret, sharedNonce, gigaLeafIndex, localLeafIndex, ownerKeysHash]);
}

/**
 * `hash_fake_nullifier`: Poseidon2([nonce, FAKE_NULLIFIER_DOMAIN])
 *
 * 2 inputs on purpose: real nullifiers have 5, so a fake one can never collide
 * with a real one. Do not "fix" this to 3.
 */
export function hashFakeNullifier({ nonce }: { nonce: bigint }): bigint {
    return poseidon2Hash([nonce, FAKE_NULLIFIER_DOMAIN]);
}

/**
 * `hash_fake_commitment`: Poseidon2([nonce, FAKE_COMMITMENT_DOMAIN])
 *
 * 2 inputs on purpose: real commitments have 3, and FAKE_COMMITMENT_DOMAIN sits
 * where asset_id would be, which is never a valid asset_id.
 */
export function hashFakeCommitment({ nonce }: { nonce: bigint }): bigint {
    return poseidon2Hash([nonce, FAKE_COMMITMENT_DOMAIN]);
}
