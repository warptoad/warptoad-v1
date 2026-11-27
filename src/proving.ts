/**
 * Turns wallet state into circuit inputs and circuit inputs into a proof.
 *
 * Nothing in here knows about the happy path or hardhat. It should survive the giga tree unchanged,
 * apart from `spendInput` getting a real giga proof and `pubRoots` real giga values.
 */
import { Noir, type CompiledCircuit, type InputMap } from "@noir-lang/noir_js";
import type { UltraHonkBackend } from "@aztec/bb.js";
import { Trees } from "@warptoad/skinny-fat-imt-js";
import { toHex, type Address, type Hex, type PublicClient } from "viem";
import { CIRCUIT_COMP_AUTH_SIZE, CIRCUIT_COMP_STORAGE_EMPTY, GIGA_RANGES_PER_PACK, JOIN_SPLIT_SELECTOR, MAX_AUTH_SIGS, MAX_TREE_DEPTH } from "./constants.js";
import {
    gigaRangeIndexOf,
    hashAssetId,
    hashCircuitComponentStorage,
    hashCommitment,
    hashPreCommitment,
    unpackGigaRanges,
    type CircuitCompAuthSigInputs,
    type CircuitCompStorage,
    type CircuitSizeFields,
} from "./hashing.js";
import type {
    Asset,
    AuthInputs,
    CircuitInputs,
    CommitmentRecipientDataInput,
    CommitmentSpendProofInput,
    MerkleProofInput,
    Note,
    PubRootsAndIndexesInput,
    SealedNote,
    UnshieldingCommitmentInput,
} from "./types.js";

/** noir_js only re-exports InputMap, the value type lives in noirc_abi which isn't a direct dependency */
type InputValue = InputMap[string];

// ---------- proving ----------

/** noir_js wants fields as strings, u32 as numbers. Turns every bigint in a nested input into hex */
export function toNoirInputs(value: unknown): InputValue {
    if (typeof value === "bigint") return toHex(value);
    if (typeof value === "number") return value;
    if (Array.isArray(value)) return value.map(toNoirInputs);
    if (typeof value === "object" && value !== null) {
        return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, toNoirInputs(v)]));
    }
    throw new Error(`can't convert ${String(value)} to a noir input`);
}

/** witness with noir_js, proof with bb.js. Also returns the public inputs bb saw, to cross check the contract */
export async function prove(
    backend: UltraHonkBackend,
    circuit: CompiledCircuit,
    inputs: CircuitInputs,
): Promise<{ proof: Hex; publicInputs: bigint[] }> {
    const noir = new Noir(circuit);
    const { witness } = await noir.execute(toNoirInputs(inputs) as InputMap);
    const proofData = await backend.generateProof(witness, { verifierTarget: "evm" });
    return {
        proof: toHex(proofData.proof),
        publicInputs: proofData.publicInputs.map(function (x) {
            return BigInt(x);
        }),
    };
}

// ---------- trees ----------

/**
 * Local mirror of a contract's commitment tree at `blockNumber` (latest if omitted).
 * Throws if the synced root doesn't match `expectedRoot`, pass the onchain root to be sure
 */
export async function syncedTree(
    contractAddress: Address,
    publicClient: PublicClient,
    treeId: bigint,
    { blockNumber, expectedRoot }: { blockNumber?: bigint; expectedRoot?: bigint } = {},
) {
    const trees = new Trees(contractAddress, publicClient);
    const synced = await trees.sync([treeId], { blockNumber: blockNumber ?? (await publicClient.getBlockNumber()) });
    const tree = synced[toHex(treeId)].tree;
    if (expectedRoot !== undefined && tree.root !== expectedRoot) {
        throw new Error(`local tree out of sync: got root ${tree.root}, expected ${expectedRoot}`);
    }
    return tree;
}

/**
 * LeanIMT proofs leave out the levels where the node is the last one and sits on the left (nothing to
 * hash with, it just moves up). The circuit wants one sibling per level, so put a 0 at those levels,
 * then pad to MAX_TREE_DEPTH. See LeafAndIndexInclusionProof in circuits/src/lib/merkle.nr
 */
export function alignSiblings(siblings: bigint[], index: bigint, edgeIndex: bigint): bigint[] {
    const aligned: bigint[] = [];
    let next = 0;
    for (let level = 0; level < MAX_TREE_DEPTH; level++) {
        const node = index >> BigInt(level);
        const edge = edgeIndex >> BigInt(level);
        const hoisted = node === edge && node % 2n === 0n;
        aligned.push(hoisted ? 0n : siblings[next++]);
    }
    if (next !== siblings.length) {
        throw new Error(`used ${next} of ${siblings.length} siblings, index or edge index is wrong`);
    }
    return aligned;
}

/** proof of `leaf` in a synced LeanIMT, in the shape the circuit wants */
export function merkleProofInput(
    tree: { indexOf(leaf: bigint): number; generateProof(index: number): { siblings: bigint[] }; size: number },
    leaf: bigint,
): { proof: MerkleProofInput; edgeIndex: bigint } {
    const index = tree.indexOf(leaf);
    if (index < 0) throw new Error(`leaf ${leaf} is not in the tree`);
    const edgeIndex = BigInt(tree.size - 1);
    const siblings = alignSiblings(tree.generateProof(index).siblings, BigInt(index), edgeIndex);
    return { proof: { index: BigInt(index), siblings }, edgeIndex };
}

// ---------- circuit input shapes ----------

export function zeros(n: number): bigint[] {
    return new Array<bigint>(n).fill(0n);
}

export function emptyProof(): MerkleProofInput {
    return { index: 0n, siblings: zeros(MAX_TREE_DEPTH) };
}

function selectorOf(n: Note): bigint {
    return n.circuitCompSelector ?? JOIN_SPLIT_SELECTOR;
}

function storageOf(n: Note): CircuitCompStorage {
    return n.circuitCompStorage ?? [...CIRCUIT_COMP_STORAGE_EMPTY];
}

/** what `Warptoad.shield` takes: everything in the leaf except the asset and amount */
export function preCommitmentHashOf(n: Note): bigint {
    return hashPreCommitment({
        ownerHash: n.ownerHash,
        sharedNonce: n.sharedNonce,
        circuitCompSelector: selectorOf(n),
        circuitCompStorageHash: hashCircuitComponentStorage({ circuitCompStorage: storageOf(n) }),
    });
}

/** the leaf a note is inserted as */
export function hashNote(n: Note): bigint {
    return hashCommitment({ preCommitmentHash: preCommitmentHashOf(n), assetId: n.assetId, amount: n.amount });
}

/**
 * a recipient slot of the circuit. It hashes the leaf from `pre_commit_hash`, `asset_id` and `amount`, nothing else of
 * the note goes in. Fakes only need a nonce
 */
export function recipientInput(n: Note): CommitmentRecipientDataInput {
    return {
        shared_nonce: n.sharedNonce,
        asset_id: n.assetId,
        amount: n.amount,
        pre_commit_hash: preCommitmentHashOf(n),
    };
}

/** `n` the way its owner hands it to someone who has to make it for them. `hashCommitment` of it is the leaf */
export function sealNote(n: Note): SealedNote {
    return { preCommitmentHash: preCommitmentHashOf(n), assetId: n.assetId, amount: n.amount };
}

/** a recipient slot for a note that was handed over sealed. The nonce stays 0, the circuit only reads it in a fake slot */
export function sealedRecipientInput(n: SealedNote): CommitmentRecipientDataInput {
    return {
        shared_nonce: 0n,
        asset_id: n.assetId,
        amount: n.amount,
        pre_commit_hash: n.preCommitmentHash,
    };
}

/**
 * a spend slot of the circuit. `ownerKeysHash` is the `hashOwnerKeys` of the note's owner, also when a swaptoad order
 * lets you spend someone else's note: the circuit hashes the note's owner hash from it and the giga index of the chain
 * the spend is on, so a wrong one gives a leaf that is in no tree. `asset` is the preimage of `n.assetId`, see
 * assets.ts: the circuit hashes the asset id from it and checks the leaf's giga index is inside one of its ranges.
 * `gigaLeafIndex` is that index: the giga index of the chain the note was inserted on, so this chain's for a spend on
 * the note's own chain. Throws if the asset does not trust it, the circuit would reject the spend. `gigaProof` stays
 * empty for a spend on the note's own chain. Fakes only need a nonce
 */
export function spendInput(
    n: Note,
    ownerKeysHash: bigint,
    asset: Asset,
    localProof: MerkleProofInput,
    localEdgeIndex: bigint,
    gigaLeafIndex: bigint,
    gigaProof: MerkleProofInput = emptyProof(),
): CommitmentSpendProofInput {
    const gigaRangeIndex = gigaRangeIndexOf(asset, gigaLeafIndex);
    if (gigaRangeIndex === -1) throw new Error(`giga index ${gigaLeafIndex} is not in any giga index range of asset ${n.assetId}`);
    // the circuit only unpacks the pack that range is in
    const gigaPackIndex = Math.floor(gigaRangeIndex / GIGA_RANGES_PER_PACK);
    return {
        commit: {
            owner_keys_hash: ownerKeysHash,
            shared_nonce: n.sharedNonce,
            amount: n.amount,
            wrapper_id: asset.wrapperId,
            circuit_comp: { selector: selectorOf(n), storage: [...storageOf(n)] },
            giga: {
                packed_ranges: [asset.packedGigaRanges0, asset.packedGigaRanges1],
                pack_index: gigaPackIndex,
                ranges: unpackGigaRanges(asset).slice(gigaPackIndex * GIGA_RANGES_PER_PACK, (gigaPackIndex + 1) * GIGA_RANGES_PER_PACK),
                range_index: gigaRangeIndex % GIGA_RANGES_PER_PACK,
            },
        },
        local_proof: localProof,
        giga_proof: gigaProof,
        local_edge_index: localEdgeIndex,
    };
}

/** fills an unused slot. Only the nonce matters, it makes the fake nullifier / commitment look random */
export function fakeNote(nonce: bigint): Note {
    return { ownerHash: 0n, sharedNonce: nonce, assetId: 0n, amount: 0n };
}

/** the asset of a fake slot, never checked by the circuit. Two zero packs are (0, 0) ranges, so giga index 0 is in them */
export const FAKE_ASSET: Asset = { packedGigaRanges0: 0n, packedGigaRanges1: 0n, wrapperId: 0n };

/** a spend slot that is not a spend. Pairs with `hashFakeNullifier(nonce)` */
export function fakeSpendInput(nonce: bigint): CommitmentSpendProofInput {
    return spendInput(fakeNote(nonce), 0n, FAKE_ASSET, emptyProof(), 0n, 0n);
}

/**
 * `spend_selectors` for a tx where join_split checks every spend. Fake slots need a known selector too, join_split
 * skips them. A swaptoad fill puts SWAP_TOAD_SELECTOR in the slots of the maker's notes instead
 */
export function joinSplitSelectors(): CircuitSizeFields {
    return [JOIN_SPLIT_SELECTOR, JOIN_SPLIT_SELECTOR, JOIN_SPLIT_SELECTOR, JOIN_SPLIT_SELECTOR];
}

/**
 * pads what a circuit component signs over to CIRCUIT_COMP_AUTH_SIZE, which is what `hash_circuit_component_auth_sig`
 * hashes. The first input is the selector of the component the signature is for
 */
export function authSigInputs(inputs: bigint[]): CircuitCompAuthSigInputs {
    if (inputs.length > CIRCUIT_COMP_AUTH_SIZE) throw new Error(`${inputs.length} auth inputs, the circuit takes ${CIRCUIT_COMP_AUTH_SIZE}`);
    return [...inputs, ...zeros(CIRCUIT_COMP_AUTH_SIZE - inputs.length)];
}

/** fills an auth slot that is not used. The circuit never verifies a slot at or after `real_auths`, so zeros are fine */
export function noAuth(): AuthInputs {
    return {
        pub_key: { x: 0n, y: 0n },
        signature: { x: 0n, y: 0n, scalar: 0n },
        inputs: authSigInputs([]),
    };
}

/**
 * `auths` of the circuit: the auth signatures a tx uses first, padded with `noAuth` to MAX_AUTH_SIGS. `real_auths` is
 * how many were passed in. join_split never needs one, so that is `padAuths([])` with `real_auths: 0`. Swaptoad orders
 * come first, in the order their notes sit in the spend and recipient slots
 */
export function padAuths(auths: AuthInputs[]): AuthInputs[] {
    if (auths.length > MAX_AUTH_SIGS) throw new Error(`${auths.length} auth signatures, the circuit takes ${MAX_AUTH_SIGS}`);
    const padded = [...auths];
    while (padded.length < MAX_AUTH_SIGS) padded.push(noAuth());
    return padded;
}

/** a recipient slot that is a normal shielded commitment, not an unshield */
export function noUnshield(): UnshieldingCommitmentInput {
    return { recipient: 0n, amount: 0n, packed_giga_ranges_0: 0n, packed_giga_ranges_1: 0n, asset_id: 0n, wrapper_id: 0n };
}

/**
 * an unshield of `amount` of `asset` to `recipient`. Takes the preimage and not the assetId: all of it is public in
 * an unshield, the circuit checks it hashes to the asset_id and the contract compares it with the wrapper factory's
 */
export function unshieldInput(recipient: Address, asset: Asset, amount: bigint): UnshieldingCommitmentInput {
    return {
        recipient: BigInt(recipient),
        amount,
        packed_giga_ranges_0: asset.packedGigaRanges0,
        packed_giga_ranges_1: asset.packedGigaRanges1,
        asset_id: hashAssetId(asset),
        wrapper_id: asset.wrapperId,
    };
}

/** an unshielding slot as the `UnshieldingCommitment` struct of Warptoad.sol, for `ShieldedTx.unshieldingCommitments` */
export function unshieldingCommitmentArg(u: UnshieldingCommitmentInput) {
    return {
        recipient: u.recipient,
        amount: u.amount,
        packedGigaRanges0: u.packed_giga_ranges_0,
        packedGigaRanges1: u.packed_giga_ranges_1,
        assetId: u.asset_id,
        wrapperId: u.wrapper_id,
    };
}

/**
 * the root part of the public inputs. TODO giga: takes the giga root and its edge index once the giga tree is
 * plugged in. Both 0 means "local spends only", the contract rejects anything else for now
 */
export function pubRoots(localRoot: bigint, localEdgeIndex: bigint, currentGigaIndex: bigint): PubRootsAndIndexesInput {
    return {
        local_root: localRoot,
        local_edge_index: localEdgeIndex,
        giga_root: 0n,
        giga_edge_index: 0n,
        current_giga_index: currentGigaIndex,
    };
}
