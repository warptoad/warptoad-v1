/**
 * A shielded tx can carry more messages than the circuit has send slots, all on one chain:
 *
 *   1. alice wraps 400 USDC and shields it
 *   2. alice proves a transfer to herself with eight messages, two more than MAX_SENDS. A relayer that swaps, drops
 *      or adds one past MAX_SENDS gets a verifier revert. Then the tx as alice made it goes through and the two
 *      extra messages are emitted with commitment 0
 *
 * Only the first MAX_SENDS message hashes are public inputs (`message_hashes`). The extra ones are bound through
 * `public_hash`, which hashes all of them and is what alice signs, see `Warptoad.formatPublicInputs`.
 *
 * Needs `pnpm noir` first. Also runs on sepolia, see test/swaptoad.ts:
 *   pnpm hardhat run test/ClaudesLilExtraMessages.test.ts --network sepolia
 */
import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import type { Hex } from "viem";
import type { Note } from "../src/types.js";
import { MAX_SENDS } from "../src/constants.js";
import { hashFakeCommitment, hashFakeNullifier, hashNullifier, hashPublic, type SendsFields, type SpendsFields } from "../src/hashing.js";
import { hashMessages } from "../src/messages.js";
import {
    fakeNote,
    fakeSpendInput,
    hashNote,
    joinSplitSelectors,
    merkleProofInput,
    padAuths,
    noUnshield,
    prove,
    pubRoots,
    recipientInput,
    spendInput,
} from "../src/proving.js";
import circuit from "../circuits/target/warptoad_v1.json" with { type: "json" };
import { connectSwapToad, privateTx, setupToken, shieldNote, signMessage, USDC, type TokenSide } from "./swaptoad.js";

describe("ClaudesLilExtraMessages", async function () {
    const w = await connectSwapToad();
    const { alice, gigaIndex, nonce } = w;
    let usdc: TokenSide;
    let deposit: Note;

    before(async () => {
        usdc = await setupToken(w, "USDC", "USD Coin", 6, alice, USDC("400"));
    });

    after(async () => {
        await w.close();
    });

    it("1. alice shields 400 USDC", async () => {
        deposit = { ownerHash: alice.ownerHash, sharedNonce: nonce(1001), assetId: usdc.id, amount: USDC("400") };
        await shieldNote(w, usdc, deposit, alice.wallet);
        assert.deepEqual((await w.tree()).leaves.slice(-1), [hashNote(deposit)]);
    });

    it("2. eight messages go through, a relayer can't swap, drop or add the extra ones", async () => {
        const localTree = await w.tree();
        const { proof: depositProof, edgeIndex } = merkleProofInput(localTree, hashNote(deposit));

        // one real new note and five fakes, so slots 1 to 5 carry messages nobody reads
        const kept: Note = { ownerHash: alice.ownerHash, sharedNonce: nonce(2001), assetId: usdc.id, amount: deposit.amount };
        const recipients = [kept, fakeNote(nonce(2002)), fakeNote(nonce(2003)), fakeNote(nonce(2004)), fakeNote(nonce(2008)), fakeNote(nonce(2009))];
        const recipientHashes = [
            hashNote(kept),
            hashFakeCommitment({ nonce: nonce(2002) }),
            hashFakeCommitment({ nonce: nonce(2003) }),
            hashFakeCommitment({ nonce: nonce(2004) }),
            hashFakeCommitment({ nonce: nonce(2008) }),
            hashFakeCommitment({ nonce: nonce(2009) }),
        ] as SendsFields;
        const nullifiers = [
            hashNullifier({ nullifierSecret: alice.nullifierSecret, sharedNonce: deposit.sharedNonce, gigaLeafIndex: gigaIndex, localLeafIndex: depositProof.index, ownerKeysHash: alice.ownerKeysHash }),
            hashFakeNullifier({ nonce: nonce(2005) }),
            hashFakeNullifier({ nonce: nonce(2006) }),
            hashFakeNullifier({ nonce: nonce(2007) }),
        ] as SpendsFields;
        // any bytes work, the contract only hashes them
        const messages: Hex[] = ["0x01", "0x02", "0x03", "0x04", "0x05", "0x06", "0x07", "0x08"];
        // all eight are signed in public_hash, the circuit only takes the first MAX_SENDS
        const allMessageHashes: bigint[] = hashMessages(messages);
        const messageHashes = allMessageHashes.slice(0, MAX_SENDS) as SendsFields;
        // what the spender authorizes: every message, unshield, nullifier and new note of this tx. The contract
        // computes the same hash, see `hashPublic`
        const unshielding = [noUnshield(), noUnshield(), noUnshield(), noUnshield(), noUnshield(), noUnshield()];
        const ts = await w.timeStamps();
        const publicHash = hashPublic({ proofExpireTimeStamp: ts.proof_expire_time_stamp, messageHashes: allMessageHashes, unshieldingCommitments: unshielding, nullifiers, recipientCommitmentHashes: recipientHashes });
        const sig = signMessage(alice.eddsaKey, publicHash);

        const { proof } = await prove(w.backend, circuit as CompiledCircuit, {
            pub_in: {
                roots: pubRoots(localTree.root, edgeIndex, gigaIndex),
                time_stamps: ts,
                public_hash: publicHash,
                message_hashes: messageHashes,
                unshielding_commits: unshielding,
                nullifiers,
                new_commit_hashes: recipientHashes,
            },
            priv_in: {
                new_commits: recipients.map(function (n) {
                    return recipientInput(n);
                }),
                real_new_commits: 1,
                spend_commits: [
                    spendInput(deposit, alice.ownerKeysHash, usdc.asset, depositProof, edgeIndex, gigaIndex),
                    fakeSpendInput(nonce(2005)),
                    fakeSpendInput(nonce(2006)),
                    fakeSpendInput(nonce(2007)),
                ],
                real_spend_commits: 1,
                owner: {
                    pub_key: alice.pubKey,
                    nullifier_secret: alice.nullifierSecret,
                    signature: { x: sig.R8[0], y: sig.R8[1], scalar: sig.S },
                },
                auths: padAuths([]),
                real_auths: 0,
                spend_selectors: joinSplitSelectors(),
            },
        });
        const tx = { ...privateTx(w, { root: localTree.root, edgeIndex, ts, nullifiers, recipientHashes, proof }), messages };

        // the extra messages are not public inputs, but public_hash is, and it hashes all of them. The generated
        // verifier reverts with its own errors instead of returning false, so no VerificationFailed to match on
        for (let slot = MAX_SENDS; slot < messages.length; slot++) {
            const swapped = [...messages];
            swapped[slot] = "0xff";
            await assert.rejects(w.warptoad.write.transactPrivate([{ ...tx, messages: swapped }]), `message ${slot} swapped`);
        }
        await assert.rejects(w.warptoad.write.transactPrivate([{ ...tx, messages: messages.slice(0, -1) }]), "extra message dropped");
        await assert.rejects(w.warptoad.write.transactPrivate([{ ...tx, messages: [...messages, "0x09"] }]), "extra message added");
        assert.deepEqual((await w.tree()).leaves.slice(-1), [hashNote(deposit)], "nothing got inserted");

        await w.send(w.warptoad.write.transactPrivate([tx]));
        assert.equal(await w.warptoad.read.nullifiers([nullifiers[0]]) > 0n, true, "alice's deposit is spent");
        assert.deepEqual((await w.tree()).leaves.slice(-6), recipientHashes);

        // one event per message, the ones past MAX_SENDS have commitment 0
        const events = await w.warptoad.getEvents.Message({}, { fromBlock: 0n });
        const emitted = events.slice(-messages.length).map(function (e) {
            return [e.args.commitment, e.args.message];
        });
        const expected = messages.map(function (message, i) {
            return [i < MAX_SENDS ? recipientHashes[i] : 0n, message];
        });
        assert.deepEqual(emitted, expected);
    });
});
