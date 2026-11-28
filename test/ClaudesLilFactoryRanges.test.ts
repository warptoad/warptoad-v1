/**
 * The giga index ranges a WrapperFactory is deployed with:
 *
 *   1. the factory the fixture deploys trusts WRAPPER_FACTORY_GIGA_RANGES, and an asset built from them shields
 *   2. a factory deployed with ranges that leave this chain out still wraps, but nothing of it can be shielded here
 *
 * The ranges are a constructor arg, so they are the same for every wrapper of a factory and they are in its address.
 * What `Warptoad.shield` does with every shape of ranges is in ClaudesLilGigaRanges.test.ts, with a mock factory.
 * Hardhat only, it deploys its own contracts.
 */
import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { network } from "hardhat";
import { encodeWrapperArgs } from "../src/assets.js";
import { NAME_PREFIX, SYMBOL_PREFIX, WRAPPER_FACTORY_GIGA_RANGES } from "../src/config.js";
import { packGigaRanges } from "../src/hashing.js";
import type { WrapperFactoryContract } from "../src/types.js";
import { deployInfra, deployWarptoad, wrap, type Deployment } from "./fixtures.js";

describe("ClaudesLilFactoryRanges", async function () {
    const { viem } = await network.create();
    const publicClient = await viem.getPublicClient();
    const [deployer] = await viem.getWalletClients();
    const holder = deployer.account.address;
    let d: Deployment;

    before(async () => {
        d = await deployWarptoad(viem, await deployInfra(viem, publicClient, deployer));
    });

    /** 1000 of a fresh mock token, wrapped by `factory`, with the args `Warptoad.shield` takes for it */
    async function wrapped(factory: WrapperFactoryContract) {
        const token = await viem.deployContract("MockERC20", ["USD Coin", "USDC", 6]);
        await token.write.mint([holder, 1000n]);
        await token.write.approve([factory.address, 1000n]);
        const wrapper = await wrap(viem, { factory, gigaIndex: d.gigaIndex }, token.address, 1000n, holder, holder);
        return { wrapper, args: encodeWrapperArgs({ wrapper: wrapper.address, underlying: token.address }) };
    }

    it("1. the fixture's factory trusts WRAPPER_FACTORY_GIGA_RANGES, this chain is in them", async () => {
        assert.deepEqual(await d.factory.read.gigaIndexRanges(), packGigaRanges(WRAPPER_FACTORY_GIGA_RANGES));

        const { wrapper, args } = await wrapped(d.factory);
        await d.warptoad.write.shield([d.factory.address, 42n, 400n, args, "0x"]);
        assert.equal(await wrapper.read.balanceOf([holder]), 600n, "400 got shielded");
    });

    it("2. a factory whose ranges leave this chain out wraps, but can't shield here", async () => {
        // this chain is giga index 0, these start at 1
        const elsewhere = packGigaRanges([{ first: d.gigaIndex + 1n, last: d.gigaIndex + 5n }]);
        const factory: WrapperFactoryContract = await viem.deployContract("WrapperFactory", [SYMBOL_PREFIX, NAME_PREFIX, d.warptoad.address, d.chainConfig.address, ...elsewhere]);
        assert.deepEqual(await factory.read.gigaIndexRanges(), elsewhere);
        // other ranges, so another address and another pot of underlying tokens
        assert.notEqual(factory.address, d.factory.address);

        const { wrapper, args } = await wrapped(factory);
        await assert.rejects(d.warptoad.write.shield([factory.address, 42n, 400n, args, "0x"]), /out side of current giga index/);
        assert.equal(await wrapper.read.balanceOf([holder]), 1000n, "nothing got burned");
    });
});
