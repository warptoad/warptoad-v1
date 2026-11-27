# Benchmarks

Written by `pnpm bench` (scripts/bench.ts), don't edit by hand. Build, circuit and gas are rewritten on every run, a
machine's section only when the bench runs on that machine.

## Build

solc 0.8.28+commit.7893614a, evm cancun, Warptoad optimizer on, 200 runs

| contract | runtime | of EIP-170 | initcode | of EIP-3860 | optimizer |
| --- | ---: | ---: | ---: | ---: | --- |
| WarptoadVerifier | 16,525 | 67.2% | 16,553 | 33.7% | on, 200 runs |
| WrapperFactory | 10,437 | 42.5% | 11,811 | 24.0% | on, 200 runs |
| Warptoad | 10,021 | 40.8% | 10,801 | 22.0% | on, 200 runs |
| WrapperERC20 | 2,367 | 9.6% | 3,228 | 6.6% | on, 200 runs |
| ChainConfig | 1,282 | 5.2% | 2,817 | 5.7% | on, 200 runs |
| TokenMetadata | 85 | 0.3% | 135 | 0.3% | on, 200 runs |

## Circuit

MAX_SPENDS 4, MAX_SENDS 6, MAX_TREE_DEPTH 40. nargo 1.0.0-beta.22, bb 5.0.0-nightly.20260523,
bb.js 5.0.0-nightly.20260525, noir_js 1.0.0-beta.22

| ACIR opcodes | gates | padded to | gates left before 2^18 | gates to cut for 2^16 | proof | public inputs | vk hash |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 53,185 | 106,287 | 131,072 | 24,780 | 40,756 | 9,152 bytes | 60 | `069bc5d6a23feba0` |

40,756 gates less till ~2x shorter proof time.

24,780 gates more till ~2x longer proof time.

## Gas

Hardhat chain, every tx the bench sent. The private txs are also in the machine tables, next to their proofs

| tx | gas |
| --- | ---: |
| transactPrivate: transfer | 1,628,418 |
| transactPrivate: unshield | 1,615,569 |
| transactPrivate: swaptoad fill | 1,619,699 |
| deploy Warptoad | 2,330,473 |
| deploy WarptoadVerifier | 3,625,277 |
| deploy WrapperFactory | 2,455,782 |
| shield (with an encrypted note) | 242,460 |
| unwrap | 75,450 |
| wrap, first time (deploys the wrapper) | 862,848 |

## Machines

<!-- machine: AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap -->
### AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap

linux 7.0.0-43-generic, vk `069bc5d6a23feba0`, Warptoad optimizer on, 200 runs. Median of 3 run(s),
peak memory is the max. Every slot carries a message. bb.js WASM startup (compile + CRS) takes another 0.69 s, not in its column.
verify gas is `WarptoadVerifier.verify` sent as a tx of its own, so with the 21k base and the proof's calldata

| tx | witness gen | witness (gz) | bb prove native | peak mem | bb.js prove wasm | peak mem | tx gas | verify gas |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| transfer | 0.43 s | 1,879 KiB (371 KiB) | 1.12 s | 206 MiB | 3.24 s | 767 MiB | 1,628,418 | 911,093 |
| unshield | 0.46 s | 1,879 KiB (371 KiB) | 1.17 s | 205 MiB | 3.35 s | 767 MiB | 1,615,569 | 911,982 |
| swaptoad fill | 0.49 s | 1,879 KiB (504 KiB) | 1.20 s | 203 MiB | 3.43 s | 768 MiB | 1,619,699 | 911,141 |
<!-- /machine -->
