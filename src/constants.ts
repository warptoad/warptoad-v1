/**
 * TypeScript mirror of `circuits/src/constants.nr`. Keep in sync by hand.
 */
import { poseidon2Hash } from "@zkpassport/poseidon2";

// how many notes 1 proof can nullify, and how many new notes it can create
export const MAX_SPENDS = 4;
export const MAX_SENDS = 6;
// a swaptoad order names at most this many of the maker's spent notes. The last nullifier is left for the taker's payment
export const SWAPTOAD_MAX_SPENDS = MAX_SPENDS - 1;
// and at most this many new notes of the maker's, with a message hash each. Not MAX_SENDS - 1, an order is still 3 new notes
export const SWAPTOAD_MAX_SENDS = MAX_SPENDS - 1;
// the order's expiry
export const SWAP_TOAD_MISC_AUTH_INPUTS = 1;
// the selector of the circuit component the signature is for, always first
export const NON_CIRCUIT_COMP_AUTH_INPUTS = 1;
// what a swaptoad maker signs: the selector, then spent note hashes, new note hashes and their message hashes, then the misc inputs
export const CIRCUIT_COMP_AUTH_SIZE = NON_CIRCUIT_COMP_AUTH_INPUTS + SWAPTOAD_MAX_SPENDS + SWAPTOAD_MAX_SENDS + SWAPTOAD_MAX_SENDS + SWAP_TOAD_MISC_AUTH_INPUTS;
// how many auth signatures a proof takes. A slot is only verified when it is below `real_auths`
export const MAX_AUTH_SIGS = 6;
// how many swaptoad orders one proof can fill. They are the first auth signatures, in the order their notes sit in the slots
export const MAX_TOAD_SWAPS = 2;
export const CIRCUIT_COMP_STORAGE_SIZE = 7;
export const CIRCUIT_COMP_STORAGE_EMPTY: readonly bigint[] = Object.freeze(
    new Array<bigint>(CIRCUIT_COMP_STORAGE_SIZE).fill(0n),
);
export const CIRCUIT_COMP_STORAGE_EMPTY_HASH: bigint = poseidon2Hash([
    ...CIRCUIT_COMP_STORAGE_EMPTY,
]);
// to match aztec note_hash_tree, also we need to put edge index at 2**40 - 1 there
// no tree resets: at ~12M leaves/day 2^40 lasts ~250 years, quantum breaks bn254 first
export const MAX_TREE_DEPTH = 40;

// asset_id = poseidon2(packed_giga_ranges_0, packed_giga_ranges_1, wrapper_id), see `packGigaRanges` in hashing.ts
// a giga index is never more than MAX_TREE_DEPTH bits, so one field fits 3 ranges: 6 numbers of 40 bits
export const GIGA_INDEX_BITS = MAX_TREE_DEPTH;
export const GIGA_RANGES_PER_PACK = 3;
export const GIGA_RANGE_PACKS = 2;
export const GIGA_RANGES_SIZE = GIGA_RANGES_PER_PACK * GIGA_RANGE_PACKS;

/** ascii "JOIN_SPLIT", right-aligned in 32 bytes */
export const JOIN_SPLIT_SELECTOR =
    0x000000000000000000000000000000000000000000004a4f494e5f53504c4954n;

/** ascii "TOAD_SWAP", right-aligned in 32 bytes */
export const SWAP_TOAD_SELECTOR =
    0x0000000000000000000000000000000000000000000000544f41445f53574150n;

export const JOIN_SPLIT_NULLIFIER_SLOT = 0x00n;
export const SWAP_NULLIFIER_SLOT = 0x00n;
export const SWAP_TIMER_NULLIFIER_SLOT = 0x01n;

/** ascii "FAKE_NULLIFIER", right-aligned in 32 bytes */
export const FAKE_NULLIFIER_DOMAIN =
    0x00000000000000000000000000000000000046414b455f4e554c4c4946494552n;
/** ascii "FAKE_COMMITMENT", right-aligned in 32 bytes */
export const FAKE_COMMITMENT_DOMAIN =
    0x000000000000000000000000000000000046414b455f434f4d4d49544d454e54n;
