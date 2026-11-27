/**
 * The giga index ranges of an asset: asset_id = poseidon2(packed_giga_ranges_0, packed_giga_ranges_1, wrapper_id),
 * 2 packs of 3 ranges each, see GIGA_INDEX_BITS in circuits/src/constants.nr.
 *
 *   sdk       `packGigaRanges` lays the ranges out the way the circuit and the contract read them
 *   circuit   a spend is only accepted when the leaf's giga index is in one of the 6 ranges. The prover only
 *             unpacks the pack that range is in and points at it
 *   contract  `Warptoad.shield` only takes an asset whose ranges hold this chain's giga index
 *
 * The circuit part only executes the circuit (witness generation), no proof: a spend on its own chain gets
 * `current_giga_index` as the giga index of its leaf, so that is the index it moves around.
 *
 * Needs `pnpm noir` first.
 */
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { before, describe, it } from "node:test";
import { network } from "hardhat";
import { Noir, type CompiledCircuit, type InputMap } from "@noir-lang/noir_js";
import type { derivePublicKey as DerivePublicKey, signMessage as SignMessage } from "@zk-kit/eddsa-poseidon";
import type { Hex } from "viem";
import { GIGA_INDEX_BITS, GIGA_RANGE_PACKS, GIGA_RANGES_PER_PACK, GIGA_RANGES_SIZE, MAX_SENDS, MAX_SPENDS } from "../src/constants.js";
import {
    hashAssetId,
    hashFakeCommitment,
    hashFakeNullifier,
    hashNullifier,
    hashOwner,
    hashOwnerKeys,
    hashPublic,
    isInGigaRanges,
    packGigaRanges,
    unpackGigaRanges,
    UNUSED_GIGA_RANGE,
    type SendsFields,
    type SpendsFields,
} from "../src/hashing.js";
import { emptyProof, fakeNote, fakeSpendInput, hashNote, joinSplitSelectors, noUnshield, padAuths, recipientInput, spendInput, toNoirInputs } from "../src/proving.js";
import { hashMessages } from "../src/messages.js";
import type { Asset, GigaIndexRange, Note, WarptoadContract } from "../src/types.js";
import circuit from "../circuits/target/warptoad_v1.json" with { type: "json" };
import { deployInfra } from "./fixtures.js";

// the esm build of eddsa-poseidon trips over blakejs' cjs exports under node, the cjs build is fine
const { derivePublicKey, signMessage } = createRequire(import.meta.url)("@zk-kit/eddsa-poseidon") as {
    derivePublicKey: typeof DerivePublicKey;
    signMessage: typeof SignMessage;
};

const MAX_GIGA_INDEX = (1n << BigInt(GIGA_INDEX_BITS)) - 1n;
// 4 ranges so the last one sits in the second pack, and one that goes up to the biggest giga index there is
const RANGES: GigaIndexRange[] = [
    { first: 3n, last: 5n },
    { first: 9n, last: 9n },
    { first: 20n, last: 30n },
    { first: 100n, last: MAX_GIGA_INDEX },
];
const IN_A_RANGE = [3n, 4n, 5n, 9n, 20n, 30n, 100n, 150n, MAX_GIGA_INDEX];
// 0 and 1: the unused ranges are (1, 0), they hold neither
const IN_NO_RANGE = [0n, 1n, 2n, 6n, 8n, 10n, 19n, 31n, 99n];

describe("ClaudesLilGigaRanges", async function () {
    const [packedGigaRanges0, packedGigaRanges1] = packGigaRanges(RANGES);

    describe("sdk", () => {
        it("packs 3 ranges per field, the first one in the lowest bits", () => {
            const bits = BigInt(GIGA_INDEX_BITS);
            assert.equal(packedGigaRanges0, 3n | (5n << bits) | (9n << (2n * bits)) | (9n << (3n * bits)) | (20n << (4n * bits)) | (30n << (5n * bits)));
            // the fourth range, then 2 unused ones: (1, 0)
            assert.equal(packedGigaRanges1, 100n | (MAX_GIGA_INDEX << bits) | (1n << (2n * bits)) | (1n << (4n * bits)));
        });

        it("unpacks back into what was packed, unused ranges included", () => {
            const unpacked = unpackGigaRanges({ packedGigaRanges0, packedGigaRanges1 });
            assert.equal(unpacked.length, GIGA_RANGES_SIZE);
            assert.deepEqual(unpacked, [...RANGES, UNUSED_GIGA_RANGE, UNUSED_GIGA_RANGE]);
        });

        it("says the same as the ranges it was given", () => {
            for (const index of IN_A_RANGE) assert.equal(isInGigaRanges({ packedGigaRanges0, packedGigaRanges1 }, index), true, `${index}`);
            for (const index of IN_NO_RANGE) assert.equal(isInGigaRanges({ packedGigaRanges0, packedGigaRanges1 }, index), false, `${index}`);
        });

        it("an asset with no ranges at all trusts nothing, not even giga index 0", () => {
            const [none0, none1] = packGigaRanges([]);
            assert.equal(isInGigaRanges({ packedGigaRanges0: none0, packedGigaRanges1: none1 }, 0n), false);
            // unlike two zero packs, which are six (0, 0) ranges
            assert.equal(isInGigaRanges({ packedGigaRanges0: 0n, packedGigaRanges1: 0n }, 0n), true);
        });

        it("refuses what does not fit", () => {
            assert.throws(() => packGigaRanges([{ first: 0n, last: MAX_GIGA_INDEX + 1n }]), /does not fit/);
            assert.throws(() => packGigaRanges(new Array(GIGA_RANGES_SIZE + 1).fill(UNUSED_GIGA_RANGE)), /giga index ranges/);
            assert.throws(() => unpackGigaRanges({ packedGigaRanges0: 1n << 240n, packedGigaRanges1: 0n }), /bits set above/);
        });
    });

    describe("circuit", () => {
        const eddsaKey = "alice's eddsa key, any bytes work";
        const nullifierSecret = 0xa11cen;
        const [x, y] = derivePublicKey(eddsaKey);
        const pubKey = { x, y };
        const ownerKeysHash = hashOwnerKeys({ spendPubKey: pubKey, nullifierSecret });
        const asset: Asset = { packedGigaRanges0, packedGigaRanges1, wrapperId: 0x1234n };
        const assetId = hashAssetId(asset);
        const MESSAGE_HASHES = hashMessages(["0x", "0x", "0x", "0x", "0x", "0x"] as Hex[]);
        // nothing checks the time here, but it is in the hash the spender signs
        const PROOF_EXPIRE_TIME_STAMP = 2n;

        /** the hints a prover gives the circuit: `ranges` are the 3 of pack `packIndex`, and `ranges[rangeIndex]` holds the giga index */
        type Hint = { packIndex: number; ranges: GigaIndexRange[]; rangeIndex: number };

        /** the 3 ranges that really are in pack `packIndex` of the asset */
        function rangesOfPack(packIndex: number): GigaIndexRange[] {
            return unpackGigaRanges(asset).slice(packIndex * GIGA_RANGES_PER_PACK, (packIndex + 1) * GIGA_RANGES_PER_PACK);
        }

        /** the honest hint for range `i` of the asset's 6 */
        function hintAt(i: number): Hint {
            const packIndex = Math.floor(i / GIGA_RANGES_PER_PACK);
            return { packIndex, ranges: rangesOfPack(packIndex), rangeIndex: i % GIGA_RANGES_PER_PACK };
        }

        /**
         * a join_split of one note into one note, both on the chain with `gigaIndex`. Resolves if the circuit accepts it.
         * Without a `hint` the sdk makes the right one
         */
        async function spendOn(gigaIndex: bigint, { spendAsset = asset, hint }: { spendAsset?: Asset; hint?: Hint } = {}) {
            const ownerHash = hashOwner({ ownerKeysHash, gigaIndex });
            const spent: Note = { ownerHash, sharedNonce: 1n, assetId, amount: 100n };
            const out: Note = { ownerHash, sharedNonce: 2n, assetId, amount: 100n };
            const recipients = [out, fakeNote(11n), fakeNote(12n), fakeNote(13n), fakeNote(17n), fakeNote(18n)];
            const recipientHashes = [
                hashNote(out),
                hashFakeCommitment({ nonce: 11n }),
                hashFakeCommitment({ nonce: 12n }),
                hashFakeCommitment({ nonce: 13n }),
                hashFakeCommitment({ nonce: 17n }),
                hashFakeCommitment({ nonce: 18n }),
            ] as SendsFields;
            const nullifiers = [
                hashNullifier({ nullifierSecret, sharedNonce: spent.sharedNonce, gigaLeafIndex: gigaIndex, localLeafIndex: 0n, ownerKeysHash: ownerKeysHash }),
                hashFakeNullifier({ nonce: 14n }),
                hashFakeNullifier({ nonce: 15n }),
                hashFakeNullifier({ nonce: 16n }),
            ] as SpendsFields;
            const unshielding = [noUnshield(), noUnshield(), noUnshield(), noUnshield(), noUnshield(), noUnshield()];
            const publicHash = hashPublic({ proofExpireTimeStamp: PROOF_EXPIRE_TIME_STAMP, messageHashes: MESSAGE_HASHES, unshieldingCommitments: unshielding, nullifiers, recipientCommitmentHashes: recipientHashes });
            const sig = signMessage(eddsaKey, publicHash);
            assert.equal(recipients.length, MAX_SENDS);
            // `spendInput` refuses a giga index the asset does not trust. So a hint of our own goes in by hand, on top
            // of a spend the sdk does want to build
            let spend = spendInput(spent, ownerKeysHash, spendAsset, emptyProof(), 0n, hint === undefined ? gigaIndex : RANGES[0].first);
            if (hint !== undefined) {
                spend = { ...spend, commit: { ...spend.commit, giga: { ...spend.commit.giga, pack_index: hint.packIndex, ranges: hint.ranges, range_index: hint.rangeIndex } } };
            }

            await new Noir(circuit as CompiledCircuit).execute(
                toNoirInputs({
                    pub_in: {
                        // a tree with only the spent note in it: the root is that leaf and the edge index is 0
                        roots: { local_root: hashNote(spent), local_edge_index: 0n, giga_root: 0n, giga_edge_index: 0n, current_giga_index: gigaIndex },
                        time_stamps: { proof_expire_time_stamp: PROOF_EXPIRE_TIME_STAMP, historic_time_stamp: 1n },
                        public_hash: publicHash,
                        message_hashes: MESSAGE_HASHES,
                        unshielding_commits: unshielding,
                        nullifiers,
                        new_commit_hashes: recipientHashes,
                    },
                    priv_in: {
                        new_commits: recipients.map(function (r) {
                            return recipientInput(r);
                        }),
                        real_new_commits: 1,
                        spend_commits: [spend, fakeSpendInput(14n), fakeSpendInput(15n), fakeSpendInput(16n)],
                        real_spend_commits: 1,
                        owner: { pub_key: pubKey, nullifier_secret: nullifierSecret, signature: { x: sig.R8[0], y: sig.R8[1], scalar: sig.S } },
                        auths: padAuths([]),
                        real_auths: 0,
                        spend_selectors: joinSplitSelectors(),
                    },
                }) as InputMap,
            );
        }

        it("accepts a spend whose giga index is in any of the ranges, both ends included", async () => {
            for (const index of IN_A_RANGE) await spendOn(index);
        });

        it("rejects a spend whose giga index is in none of them, whichever range the prover points at", async () => {
            for (const index of IN_NO_RANGE) {
                // the sdk does not even build it
                await assert.rejects(spendOn(index), /is not in any giga index range/, `${index}`);
                for (let i = 0; i < GIGA_RANGES_SIZE; i++) {
                    await assert.rejects(spendOn(index, { hint: hintAt(i) }), /giga index is not in the giga index range/, `${index} in range ${i}`);
                }
            }
        });

        it("rejects a hint that points at another range, or at nothing", async () => {
            // 4 is in range 0, not in the others
            await spendOn(4n, { hint: hintAt(0) });
            for (let i = 1; i < GIGA_RANGES_SIZE; i++) {
                await assert.rejects(spendOn(4n, { hint: hintAt(i) }), /giga index is not in the giga index range/, `range ${i}`);
            }
            // past the last range of a pack, and past the last pack
            await assert.rejects(spendOn(4n, { hint: { ...hintAt(0), rangeIndex: GIGA_RANGES_PER_PACK } }), /giga_range_index does not point at one of the giga index ranges/);
            await assert.rejects(spendOn(4n, { hint: { ...hintAt(0), packIndex: GIGA_RANGE_PACKS } }), /giga_pack_index does not point at one of the packs/);
        });

        it("rejects unpacked ranges that are not the ones in the pack", async () => {
            // made up: a range that holds giga index 6, which the asset does not trust
            const madeUp = [{ first: 6n, last: 6n }, ...rangesOfPack(0).slice(1)];
            await assert.rejects(spendOn(6n, { hint: { packIndex: 0, ranges: madeUp, rangeIndex: 0 } }), /giga_ranges are not the ranges packed/);
            // real ranges, but of the other pack
            await assert.rejects(spendOn(4n, { hint: { packIndex: 1, ranges: rangesOfPack(0), rangeIndex: 0 } }), /giga_ranges are not the ranges packed/);
            // a first that is too big to be a giga index, made to add up to the same pack: 3 + 5 * 2^40 == (3 + 2^40) + 4 * 2^40
            const overflowing = [{ first: 3n + (1n << BigInt(GIGA_INDEX_BITS)), last: 4n }, ...rangesOfPack(0).slice(1)];
            await assert.rejects(spendOn(4n, { hint: { packIndex: 0, ranges: overflowing, rangeIndex: 0 } }));
        });

        it("rejects packs that are not the ones in the asset_id", async () => {
            // the same asset, but the prover claims it also trusts giga index 6
            const [wider0, wider1] = packGigaRanges([...RANGES, { first: 6n, last: 6n }]);
            // the circuit hashes the asset_id from the packs, so other packs are another leaf. That one is not in the local
            // tree, the spend is then read as coming from another chain, at the giga index of its (empty) giga proof
            await assert.rejects(spendOn(6n, { spendAsset: { ...asset, packedGigaRanges0: wider0, packedGigaRanges1: wider1 } }), /giga index is not in the giga index range/);
        });
    });

    describe("contract", async () => {
        const { viem } = await network.create();
        const publicClient = await viem.getPublicClient();
        const [deployer] = await viem.getWalletClients();
        const GIGA_INDEX = 150n;
        let warptoad: WarptoadContract;
        let factory: Awaited<ReturnType<typeof viem.deployContract<"MockWrapperFactory">>>;

        before(async () => {
            const infra = await deployInfra(viem, publicClient, deployer);
            // this chain at giga index 150 instead of the 0 the local chain config gives it
            const chainConfig = await viem.deployContract("ChainConfig", [[31337n], [{ gigaIndex: GIGA_INDEX, chainSymbol: "local", chainName: "Local" }]]);
            const verifier = await viem.deployContract("WarptoadVerifier");
            warptoad = await viem.deployContract("Warptoad", [verifier.address, BigInt(MAX_SPENDS), BigInt(MAX_SENDS), chainConfig.address], {
                libraries: { SkinnyIMTPoseidon2WriteStorage: infra.skinnyIMT },
            });
            factory = await viem.deployContract("MockWrapperFactory");
            assert.equal(BigInt(await warptoad.read.gigaIndex()), GIGA_INDEX);
        });

        async function shieldWith(ranges: GigaIndexRange[]) {
            await factory.write.setGigaIndexRanges(packGigaRanges(ranges));
            await warptoad.write.shield([factory.address, 42n, 400n, "0x", "0x"]);
        }

        it("shields an asset that trusts this chain, whichever of the 6 ranges holds it", async () => {
            const other: GigaIndexRange = { first: 3n, last: 5n };
            for (let slot = 0; slot < GIGA_RANGES_SIZE; slot++) {
                const ranges = new Array<GigaIndexRange>(GIGA_RANGES_SIZE).fill(other);
                ranges[slot] = { first: 100n, last: 200n };
                await shieldWith(ranges);
            }
            // both ends are included
            await shieldWith([{ first: GIGA_INDEX, last: GIGA_INDEX }]);
            await shieldWith([{ first: 0n, last: GIGA_INDEX }]);
            await shieldWith([{ first: GIGA_INDEX, last: MAX_GIGA_INDEX }]);
        });

        it("refuses an asset that does not trust this chain", async () => {
            const outside = /out side of current giga index/;
            await assert.rejects(shieldWith([]), outside);
            await assert.rejects(shieldWith([{ first: 0n, last: GIGA_INDEX - 1n }]), outside);
            await assert.rejects(shieldWith([{ first: GIGA_INDEX + 1n, last: MAX_GIGA_INDEX }]), outside);
            await assert.rejects(shieldWith([{ first: 3n, last: 5n }, { first: 9n, last: 9n }, { first: 20n, last: 30n }, { first: 151n, last: 200n }]), outside);
        });
    });
});
