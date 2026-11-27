/**
 * Two swaptoad orders filled in one proof and one tx, all on one chain. The fee abstraction case: tony has DAI and no
 * ETH for gas, so he buys the gas money in the same tx as the trade he came for, and a relayer sends it
 *
 *   1. tony wraps 150 DAI and shields it as a 100 and a 50 note. mark shields 99 USDC into a swaptoad note, maria
 *      0.0005 ETH into one
 *   2. mark signs an order: his 99 USDC for 99 DAI. maria signs one: her 0.0005 ETH for 1 DAI. Neither knows about the
 *      other, or where in a tx their order ends up. tony fills both with his 100 DAI note in one proof. He keeps the
 *      99 USDC, the 0.0005 ETH is unshielded to ronnie the relayer, who sends the tx
 *   3. mark and maria unshield the DAI tony made for them, tony his 99 USDC and the 50 DAI he never touched
 *
 * The slots of the fill, see step 2:
 *
 *   spend   | mark's 99 USDC | maria's 0.0005 ETH | tony's 100 DAI | fake           |
 *             order 0          order 1              join_split
 *   new     | ETH to ronnie  | mark's 99 DAI      | maria's 1 DAI  | tony's 99 USDC | fake | fake |
 *             unshield         order 0              order 1
 *
 * An order uses as many slots in a row as it has notes, the first order starts at the first slot and the next one
 * right after it. Unshields have to come first, that is the contract's rule, so the new notes of the orders start
 * after them.
 *
 * Nobody gets change here: tony's 150 DAI are two notes and the makers sell their notes whole. That is from when a
 * proof had 4 new notes. It has 6 now, so tony's 50 DAI of change would fit in one of the fake slots.
 *
 * ETH is a mock WETH here, the factory wraps erc20s. Hardhat only, it needs more accounts than the live config has.
 * Needs `pnpm noir` first. The single order version is ClaudesLilSwapToadFill.test.ts
 */
import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import { parseUnits, type Hex } from "viem";
import type { AuthInputs, Note, SealedNote } from "../src/types.js";
import { JOIN_SPLIT_SELECTOR, SWAP_TOAD_SELECTOR } from "../src/constants.js";
import {
    hashCircuitComponentAuthSig,
    hashCommitment,
    hashFakeCommitment,
    hashFakeNullifier,
    hashNullifier,
    hashPublic,
    type SendsFields,
    type SpendsFields,
} from "../src/hashing.js";
import { hashMessages } from "../src/messages.js";
import {
    fakeNote,
    fakeSpendInput,
    hashNote,
    merkleProofInput,
    noUnshield,
    padAuths,
    prove,
    pubRoots,
    recipientInput,
    sealedRecipientInput,
    sealNote,
    spendInput,
    unshieldInput,
} from "../src/proving.js";
import circuit from "../circuits/target/warptoad_v1.json" with { type: "json" };
import {
    connectSwapToad,
    DAI,
    privateTx,
    setupToken,
    shieldNote,
    signMessage,
    swapToadNote,
    swapToadOrder,
    swapToadStorageOf,
    unshieldAndUnwrap,
    USDC,
    type Party,
    type SwapToadNote,
    type TokenSide,
} from "./swaptoad.js";

const ETH = (amount: string) => parseUnits(amount, 18);

/** everything a maker hands a taker, see `makeOrder` */
type SignedOrder = {
    offered: Note;
    offeredOwnerKeysHash: bigint;
    auth: AuthInputs;
    payment: SealedNote;
    message: Hex;
};

describe("ClaudesLilTwoSwapsOneProof", async function () {
    const w = await connectSwapToad();
    assert.equal(w.live, false, "needs 4 accounts next to the deployer's, the live config has 2");
    const { gigaIndex, nonce } = w;
    const [, , , tonyWallet, markWallet, mariaWallet, ronnieWallet] = await w.viem.getWalletClients();
    const tony: Party = w.party("tony's eddsa key", 0x7001n, tonyWallet);
    const mark: Party = w.party("mark's eddsa key", 0x7002n, markWallet);
    const maria: Party = w.party("maria's eddsa key", 0x7003n, mariaWallet);
    // ronnie only relays, he has nothing shielded and no keys but his eth account
    const ronnieAddress = ronnieWallet.account.address;

    let dai: TokenSide;
    let usdc: TokenSide;
    let weth: TokenSide;

    // tony's 150 DAI: the note he trades with and the one he keeps
    let tonyDai: Note;
    let tonyRest: Note;
    // the makers' swaptoad notes, each with an owner, an order key and a nullifier secret of its own, see `swapToadNote`
    let markUsdc: SwapToadNote;
    let mariaEth: SwapToadNote;
    // what the fill leaves them with, unshielded in step 3
    let markPayment: SwapToadNote;
    let mariaPayment: SwapToadNote;
    let tonyUsdc: Note;

    /**
     * a maker's side, all of it before a taker shows up: the order over the note they sell whole and the note they
     * want for it, and what they hand a taker. The offered note goes in full, with the owner keys hash it sits under.
     * The note they want goes sealed, with the message it has to be announced in. No slot numbers anywhere, the maker
     * does not know what else is in the tx their order gets filled in
     */
    function makeOrder(offered: SwapToadNote, payment: SwapToadNote, message: Hex, expiry: bigint): SignedOrder {
        const order = swapToadOrder({
            newCommitHashes: [hashNote(payment.note)],
            spendCommitHashes: [hashNote(offered.note)],
            messageHashes: [hashMessages([message])[0]],
            expiry,
        });
        const sig = signMessage(offered.orderKey, hashCircuitComponentAuthSig({ authSigInputs: order }));
        return {
            offered: offered.note,
            offeredOwnerKeysHash: offered.owner.ownerKeysHash,
            auth: {
                pub_key: swapToadStorageOf(offered.note).orderPubKey,
                signature: { x: sig.R8[0], y: sig.R8[1], scalar: sig.S },
                inputs: order,
            },
            payment: sealNote(payment.note),
            message,
        };
    }

    before(async () => {
        dai = await setupToken(w, "DAI", "Dai Stablecoin", 18, tony, DAI("150"));
        usdc = await setupToken(w, "USDC", "USD Coin", 6, mark, USDC("99"));
        weth = await setupToken(w, "WETH", "Wrapped Ether", 18, maria, ETH("0.0005"));
    });

    after(async () => {
        await w.close();
    });

    it("1. tony shields 150 DAI as 100 and 50, mark 99 USDC and maria 0.0005 ETH into swaptoad notes", async () => {
        // the makers' order keys work on their notes for a day
        const authExpiry = (await w.timeStamps()).proof_expire_time_stamp + 86400n;
        tonyDai = { ownerHash: tony.ownerHash, sharedNonce: nonce(1001), assetId: dai.id, amount: DAI("100") };
        tonyRest = { ownerHash: tony.ownerHash, sharedNonce: nonce(1002), assetId: dai.id, amount: DAI("50") };
        markUsdc = swapToadNote(w, mark, { assetId: usdc.id, amount: USDC("99"), authExpiry }, 1010);
        mariaEth = swapToadNote(w, maria, { assetId: weth.id, amount: ETH("0.0005"), authExpiry }, 1020);
        await shieldNote(w, dai, tonyDai, tony.wallet);
        await shieldNote(w, dai, tonyRest, tony.wallet);
        await shieldNote(w, usdc, markUsdc.note, mark.wallet);
        await shieldNote(w, weth, mariaEth.note, maria.wallet);

        assert.equal(await dai.wrapper.read.balanceOf([tony.wallet.account.address]), 0n, "all of it is shielded");
        assert.deepEqual((await w.tree()).leaves.slice(-4), [hashNote(tonyDai), hashNote(tonyRest), hashNote(markUsdc.note), hashNote(mariaEth.note)]);
    });

    it("2. tony fills mark's and maria's orders in one proof, ronnie relays it and gets the ETH", async () => {
        const ts = await w.timeStamps();
        const authExpiry = ts.proof_expire_time_stamp + 86400n;
        const orderExpiry = ts.proof_expire_time_stamp + 3600n;

        // ---- mark's side: 99 USDC for 99 DAI. Any bytes work as a message, the contract only hashes them. He would
        // encrypt his payment note to himself there
        markPayment = swapToadNote(w, mark, { assetId: dai.id, amount: DAI("99"), authExpiry }, 2010);
        const fromMark = makeOrder(markUsdc, markPayment, "0xaa", orderExpiry);

        // ---- maria's side: 0.0005 ETH for 1 DAI. She has never heard of mark
        mariaPayment = swapToadNote(w, maria, { assetId: dai.id, amount: DAI("1"), authExpiry }, 2020);
        const fromMaria = makeOrder(mariaEth, mariaPayment, "0xbb", orderExpiry);

        // ---- tony's side: `fromMark`, `fromMaria`, his own DAI note and what is on chain
        const localTree = await w.tree();
        const { proof: markProof, edgeIndex } = merkleProofInput(localTree, hashNote(fromMark.offered));
        const { proof: mariaProof } = merkleProofInput(localTree, hashNote(fromMaria.offered));
        const { proof: daiProof } = merkleProofInput(localTree, hashNote(tonyDai));
        // he pays both with one note and there is no slot left for change, so the prices have to add up to it
        assert.equal(fromMark.payment.amount + fromMaria.payment.amount, tonyDai.amount);
        // what he gets: mark's USDC as a note of his own, maria's ETH goes straight out to ronnie. An unshield is a
        // recipient note too, whatever is in its pre commitment hash, it never gets inserted
        tonyUsdc = { ownerHash: tony.ownerHash, sharedNonce: nonce(2001), assetId: usdc.id, amount: fromMark.offered.amount };
        const gasMoney: Note = { ownerHash: BigInt(ronnieAddress), sharedNonce: 0n, assetId: weth.id, amount: fromMaria.offered.amount };

        // new slots: the unshield has to be first. Then mark's note, his is the first order, then maria's, then tony's own.
        // The last two stay fake
        const recipientHashes = [
            hashNote(gasMoney),
            hashCommitment(fromMark.payment),
            hashCommitment(fromMaria.payment),
            hashNote(tonyUsdc),
            hashFakeCommitment({ nonce: nonce(2003) }),
            hashFakeCommitment({ nonce: nonce(2004) }),
        ] as SendsFields;
        // each maker's message goes in the slot of the note it is for, the others are tony's to fill
        const messages: Hex[] = ["0x01", fromMark.message, fromMaria.message, "0x04", "0x05", "0x06"];
        const messageHashes = hashMessages(messages);
        // spend slots: mark's note, maria's note, then tony's. The makers' notes are nullified with the secret in their
        // storage and the owner keys hash they sit under, tony's with his own
        const markStorage = swapToadStorageOf(fromMark.offered);
        const mariaStorage = swapToadStorageOf(fromMaria.offered);
        const nullifiers = [
            hashNullifier({ nullifierSecret: markStorage.sharedNullifierSecret, sharedNonce: fromMark.offered.sharedNonce, gigaLeafIndex: gigaIndex, localLeafIndex: markProof.index, ownerKeysHash: fromMark.offeredOwnerKeysHash }),
            hashNullifier({ nullifierSecret: mariaStorage.sharedNullifierSecret, sharedNonce: fromMaria.offered.sharedNonce, gigaLeafIndex: gigaIndex, localLeafIndex: mariaProof.index, ownerKeysHash: fromMaria.offeredOwnerKeysHash }),
            hashNullifier({ nullifierSecret: tony.nullifierSecret, sharedNonce: tonyDai.sharedNonce, gigaLeafIndex: gigaIndex, localLeafIndex: daiProof.index, ownerKeysHash: tony.ownerKeysHash }),
            hashFakeNullifier({ nonce: nonce(2002) }),
        ] as SpendsFields;
        // what tony authorizes: every message, unshield, nullifier and new note of this tx, and until when. Ronnie
        // can't change any of it, the contract computes the same hash, see `hashPublic`
        const unshielding = [unshieldInput(ronnieAddress, weth.asset, gasMoney.amount), noUnshield(), noUnshield(), noUnshield(), noUnshield(), noUnshield()];
        const publicHash = hashPublic({ proofExpireTimeStamp: ts.proof_expire_time_stamp, messageHashes, unshieldingCommitments: unshielding, nullifiers, recipientCommitmentHashes: recipientHashes });
        const sig = signMessage(tony.eddsaKey, publicHash);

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
                new_commits: [
                    recipientInput(gasMoney),
                    sealedRecipientInput(fromMark.payment),
                    sealedRecipientInput(fromMaria.payment),
                    recipientInput(tonyUsdc),
                    recipientInput(fakeNote(nonce(2003))),
                    recipientInput(fakeNote(nonce(2004))),
                ],
                real_new_commits: 4,
                spend_commits: [
                    spendInput(fromMark.offered, fromMark.offeredOwnerKeysHash, usdc.asset, markProof, edgeIndex, gigaIndex),
                    spendInput(fromMaria.offered, fromMaria.offeredOwnerKeysHash, weth.asset, mariaProof, edgeIndex, gigaIndex),
                    spendInput(tonyDai, tony.ownerKeysHash, dai.asset, daiProof, edgeIndex, gigaIndex),
                    fakeSpendInput(nonce(2002)),
                ],
                real_spend_commits: 3,
                // tony owns the third spend and signs the tx, the two order signatures authorise the first two
                owner: {
                    pub_key: tony.pubKey,
                    nullifier_secret: tony.nullifierSecret,
                    signature: { x: sig.R8[0], y: sig.R8[1], scalar: sig.S },
                },
                // the orders in the order their notes sit in the slots: mark's first, then maria's
                auths: padAuths([fromMark.auth, fromMaria.auth]),
                real_auths: 2,
                // swaptoad checks the makers' notes against their orders, join_split checks tony's own. Fakes are join_split's
                spend_selectors: [SWAP_TOAD_SELECTOR, SWAP_TOAD_SELECTOR, JOIN_SPLIT_SELECTOR, JOIN_SPLIT_SELECTOR],
            },
        });

        const unshield = { recipient: ronnieAddress, note: gasMoney, side: weth };
        const tx = { ...privateTx(w, { root: localTree.root, edgeIndex, ts, nullifiers, recipientHashes, proof, unshield }), messages };
        // ronnie pays the gas for it, tony never needed ETH
        await w.send(w.warptoad.write.transactPrivate([tx], { account: ronnieWallet.account }));

        assert.equal(await weth.wrapper.read.balanceOf([ronnieAddress]), gasMoney.amount, "ronnie got the ETH, wrapped");
        assert.equal(await w.warptoad.read.nullifiers([nullifiers[0]]) > 0n, true, "mark's USDC note is spent");
        assert.equal(await w.warptoad.read.nullifiers([nullifiers[1]]) > 0n, true, "maria's ETH note is spent");
        assert.equal(await w.warptoad.read.nullifiers([nullifiers[2]]) > 0n, true, "tony's DAI note is spent");
        // the unshield stays out of the tree, the three notes and the two fakes go in
        assert.deepEqual((await w.tree()).leaves.slice(-5), recipientHashes.slice(1));
        // neither order can be filled twice
        await assert.rejects(w.warptoad.write.transactPrivate([tx], { account: ronnieWallet.account }), /NullifierAlreadySpent/);

        // ronnie unwraps it on the factory, like any wrapper token
        await w.send(w.factory.write.unWrap([weth.wrapper.address, gasMoney.amount, ronnieAddress], { account: ronnieWallet.account }));
        assert.equal(await weth.token.read.balanceOf([ronnieAddress]), ETH("0.0005"));
    });

    it("3. mark and maria unshield their DAI, tony his 99 USDC and the 50 DAI he kept", async () => {
        // the makers' notes were built by tony, so this is the proof they came out spendable
        await unshieldAndUnwrap(w, dai, markPayment.note, markPayment.owner, 3000);
        await unshieldAndUnwrap(w, dai, mariaPayment.note, mariaPayment.owner, 4000);
        await unshieldAndUnwrap(w, usdc, tonyUsdc, tony, 5000);
        await unshieldAndUnwrap(w, dai, tonyRest, tony, 6000);
        assert.equal(await dai.token.read.balanceOf([mark.wallet.account.address]), DAI("99"));
        assert.equal(await dai.token.read.balanceOf([maria.wallet.account.address]), DAI("1"));
        assert.equal(await usdc.token.read.balanceOf([tony.wallet.account.address]), USDC("99"));
        assert.equal(await dai.token.read.balanceOf([tony.wallet.account.address]), DAI("50"), "150 - 100");
    });
});
