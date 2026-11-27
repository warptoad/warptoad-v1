use poseidon::poseidon2::Poseidon2;

// how many commits 1 proof can nullify, and how many new commits it can create
pub global MAX_SPENDS: u32 = 4;
pub global MAX_SENDS: u32 = 6;
// ORDER SIZE is limited by the max amount of nullifiers emitted
// 3x nullifiers to spend 3 maker commitments. Then 1x nullifier to spend takers payement commitment
// But do remember that a maker making a order with 3 different asset_ids, all partially spend commitments
// will cause 3 change commitments being made for maker. That is 3x3 new commitments, not possible to fill!
// TLDR: bigger then 1 order_size = nft only / all fully spend commitments

// --- TODO for the "fee abstraction" use case. make circuit size for spends 4 but new_commits 6: ---
// ex: DAI -> USDC. But no eth for gas
//-------------------------------------------
// maker spend: 150 USDC
// maker spend: 1 ETH
// taker spend: 100 DAI
// ----total commits spend/nullified: 3 ----
// taker takes:     0.0005 ETH (unshielded,spend for gas)
// taker takes:     0.00002345 ETH reshielded after gas spend had something left over
// taker takes:     99 USDC (the trade they wanted)
// maker takes:     100 DAI (trade they provided)
// maker change:    0.9995 ETH
// maker change:    51 USDC
// ---- total new commits created: 6 -------
// Nullifiers are also more limited when doing frame txs. Since they are a constraint on spendability.
// And therefor are part of the verification frame. Which has tight af limits

// but not other way around.
pub global SWAPTOAD_MAX_SPENDS: u32 = MAX_SPENDS - 1;
// not MAX_SENDS - 1: a order is still 3 new commits. Making this bigger changes what a maker signs
pub global SWAPTOAD_MAX_SENDS: u32 = MAX_SPENDS - 1;
pub global SWAP_TOAD_MISC_AUTH_INPUTS: u32 = 1;
// 3*order_size because maker want to sign either 3 commit_hash to constrain payment (so ex recieve 3 different asset_ids)
// Or sell 3 different asset_ids
// then it also needs to contrain the public messages hashes in the case of recieving 3 payment commitments
pub global NON_CIRCUIT_COMP_AUTH_INPUTS: u32 = 1;
pub global CIRCUIT_COMP_AUTH_SIZE: u32 = NON_CIRCUIT_COMP_AUTH_INPUTS
    + SWAPTOAD_MAX_SPENDS           // maker commits spend
    + SWAPTOAD_MAX_SENDS            // maker change commits
    + SWAPTOAD_MAX_SENDS            // maker change commits encypted blobs
    + SWAP_TOAD_MISC_AUTH_INPUTS    // order expiry
;

pub global CIRCUIT_COMP_STORAGE_SIZE: u32 = 7;
pub global CIRCUIT_COMP_STORAGE_EMPTY: [Field; CIRCUIT_COMP_STORAGE_SIZE] = std::mem::zeroed();
pub global CIRCUIT_COMP_STORAGE_EMPTY_HASH: Field =
    Poseidon2::hash(CIRCUIT_COMP_STORAGE_EMPTY, CIRCUIT_COMP_STORAGE_SIZE);
// to match aztec note_hash_tree, also we need to put edge index at 2**40 - 1 there
// no tree resets: at ~12M leaves/day 2^40 lasts ~250 years, quantum breaks bn254 first
pub global MAX_TREE_DEPTH: u32 = 40;

pub global MAX_AUTH_SIGS: u32 = 6;
// TODO assert this number does not go higher then MAX_AUTH_SIGS and MAX_SPENDS
// one use case for 2 swaps that is important
// user swaps 1 nft for another users 1 nft.
// but user has no eth for gas, only DAI. That other user also has no eth. So who pays?
// A second market maker!
// so i 1 proof, 1 tx:
// swap nft #420 for nft #120 (mark x tony)
// swap 1 DAI for 0.0005 eth (tony x maria)
pub global MAX_TOAD_SWAPS: u32 = 2;

// asset_id = poseidon2(packed_giga_ranges_0, packed_giga_ranges_1, wrapper_id)
// a giga index is never more then MAX_TREE_DEPTH bits. So one Field fits 3 ranges: 6 numbers of 40 bits = 240 bits
//   | first_0 | last_0 | first_1 | last_1 | first_2 | last_2 |     <- first_0 sits in the lowest 40 bits
// 2 packs + wrapper_id is exactly what poseidon2 absorbs in 1 permutation. So 6 ranges for the price of 1 hash
// an unused range is first > last, like (1, 0). NOT (0, 0), that one allows giga index 0!
pub global GIGA_INDEX_BITS: u32 = MAX_TREE_DEPTH;
// 2^GIGA_INDEX_BITS
pub global GIGA_INDEX_SHIFT: Field = 0x10000000000;
pub global GIGA_RANGES_PER_PACK: u32 = 3;
pub global GIGA_RANGE_PACKS: u32 = 2;
pub global GIGA_RANGES_SIZE: u32 = GIGA_RANGES_PER_PACK * GIGA_RANGE_PACKS;
//   let unPadded = [...new TextEncoder().encode("JOIN_SPLIT")].map(b=>b.toString(16));
//     "0x" + [...new Array(32-unPadded.length).fill("00"), ...unPadded].join("");
pub global JOIN_SPLIT_SELECTOR: Field =
    0x000000000000000000000000000000000000000000004a4f494e5f53504c4954;

pub global SWAP_TOAD_SELECTOR: Field =
    0x0000000000000000000000000000000000000000000000544f41445f53574150;

pub global JOIN_SPLIT_NULLIFIER_SLOT: Field = 0x00;
pub global SWAP_NULLIFIER_SLOT: Field = 0x00;
pub global SWAP_TIMER_NULLIFIER_SLOT: Field = 0x01;

// let unPadded = [...new TextEncoder().encode("FAKE_NULLIFIER")].map(b=>b.toString(16));
//     "0x" + [...new Array(32-unPadded.length).fill("00"), ...unPadded].join("");
pub global FAKE_NULLIFIER_DOMAIN: Field =
    0x00000000000000000000000000000000000046414b455f4e554c4c4946494552;
pub global FAKE_COMMIT_DOMAIN: Field =
    0x000000000000000000000000000000000046414b455f434f4d4d49544d454e54;
