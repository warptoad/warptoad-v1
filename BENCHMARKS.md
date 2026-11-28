# Benchmarks

Written by `pnpm bench` (scripts/bench.ts), don't edit by hand. Build, circuit and gas are rewritten on every run, a
machine's section only when the bench runs on that machine.

## Build

solc 0.8.28+commit.7893614a, evm cancun, Warptoad optimizer on, 200 runs

| contract | runtime | of EIP-170 | initcode | of EIP-3860 | optimizer |
| --- | ---: | ---: | ---: | ---: | --- |
| WarptoadVerifier | 16,524 | 67.2% | 16,552 | 33.7% | on, 200 runs |
| WrapperFactory | 10,437 | 42.5% | 11,839 | 24.1% | on, 200 runs |
| Warptoad | 10,021 | 40.8% | 10,801 | 22.0% | on, 200 runs |
| WrapperERC20 | 2,367 | 9.6% | 3,228 | 6.6% | on, 200 runs |
| ChainConfig | 1,282 | 5.2% | 2,817 | 5.7% | on, 200 runs |
| TokenMetadata | 85 | 0.3% | 135 | 0.3% | on, 200 runs |

## Circuit

MAX_SPENDS 4, MAX_SENDS 6, MAX_TREE_DEPTH 40. nargo 1.0.0-beta.22, bb 5.0.0-nightly.20260523,
bb.js 5.0.0-nightly.20260525, noir_js 1.0.0-beta.22

| ACIR opcodes | gates | padded to | gates left before 2^18 | gates to cut for 2^16 | proof | public inputs | vk hash |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 53,188 | 106,291 | 131,072 | 24,776 | 40,760 | 9,152 bytes | 60 | `1deec383cf54af24` |

40,760 gates less till ~2x shorter proof time.

24,776 gates more till ~2x longer proof time.

## Gas

Hardhat chain, every tx the bench sent. Every slot of a private tx carries a message. verify gas is
`WarptoadVerifier.verify` with that tx's proof, sent as a tx of its own, so with the 21k base and the proof's calldata

| tx | gas | verify gas |
| --- | ---: | ---: |
| transactPrivate: transfer | 1,628,370 | 911,020 |
| transactPrivate: unshield | 1,615,737 | 912,211 |
| transactPrivate: swaptoad fill | 1,619,783 | 911,213 |
| deploy Warptoad | 2,330,473 |  |
| deploy WarptoadVerifier | 3,625,061 |  |
| deploy WrapperFactory | 2,456,637 |  |
| shield (with an encrypted note) | 242,424 |  |
| unwrap | 75,450 |  |
| wrap, first time (deploys the wrapper) | 862,848 |  |

## Machines

<!-- machine: AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap -->
### AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap

linux 7.0.0-43-generic, vk `1deec383cf54af24`, Warptoad optimizer on, 200 runs. Median of 3 run(s),
peak memory is the max.

#### native bb

`bb prove` from the CLI, with starting bb and loading the CRS

| tx | witness (gz) | prove | peak mem |
| --- | ---: | ---: | ---: |
| transfer | 1,880 KiB (371 KiB) | 0.91 s | 204 MiB |
| unshield | 1,880 KiB (371 KiB) | 0.92 s | 204 MiB |
| swaptoad fill | 1,880 KiB (504 KiB) | 0.99 s | 202 MiB |

#### bb.js

WASM, what a browser wallet runs. Witness gen is noir_js. Startup (wasm compile + CRS) takes another 0.61 s, not in prove.

| tx | witness gen | prove | peak mem |
| --- | ---: | ---: | ---: |
| transfer | 0.41 s | 2.63 s | 770 MiB |
| unshield | 0.37 s | 2.75 s | 771 MiB |
| swaptoad fill | 0.42 s | 2.94 s | 769 MiB |
<!-- /machine -->
