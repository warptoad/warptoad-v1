# Benchmarks

Written by `pnpm bench` (scripts/bench.ts), don't edit by hand. Build, circuit and gas are rewritten on every run, a
machine's section only when the bench runs on that machine.

## Build

solc 0.8.28+commit.7893614a, evm cancun, Warptoad optimizer on, 200 runs

| contract | runtime | of EIP-170 | initcode | of EIP-3860 | optimizer |
| --- | ---: | ---: | ---: | ---: | --- |
| WarptoadVerifier | 16,520 | 67.2% | 16,548 | 33.7% | on, 200 runs |
| WrapperFactory | 10,437 | 42.5% | 11,811 | 24.0% | on, 200 runs |
| Warptoad | 9,436 | 38.4% | 10,078 | 20.5% | on, 200 runs |
| WrapperERC20 | 2,367 | 9.6% | 3,228 | 6.6% | on, 200 runs |
| ChainConfig | 1,282 | 5.2% | 2,817 | 5.7% | on, 200 runs |
| TokenMetadata | 85 | 0.3% | 135 | 0.3% | on, 200 runs |

## Circuit

CIRCUIT_SIZE 4, MAX_TREE_DEPTH 40. nargo 1.0.0-beta.22, bb 5.0.0-nightly.20260523,
bb.js 5.0.0-nightly.20260525, noir_js 1.0.0-beta.22

| ACIR opcodes | gates | padded to | gates left before 2^18 | gates to cut for 2^16 | proof | public inputs | vk hash |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 52,929 | 105,273 | 131,072 | 25,794 | 39,742 | 9,152 bytes | 44 | `1989e7f60485d73e` |

39,742 gates less till ~2x shorter proof time.

25,794 gates more till ~2x longer proof time.

## Gas

Hardhat chain, every tx the bench sent. The private txs are also in the machine tables, next to their proofs

| tx | gas |
| --- | ---: |
| transactPrivate: transfer | 1,444,534 |
| transactPrivate: unshield | 1,400,258 |
| transactPrivate: swaptoad fill | 1,412,763 |
| deploy Warptoad | 2,207,833 |
| deploy WarptoadVerifier | 3,624,185 |
| deploy WrapperFactory | 2,455,782 |
| shield (with an encrypted note) | 242,400 |
| unwrap | 75,450 |
| wrap, first time (deploys the wrapper) | 862,848 |

## Machines

<!-- machine: AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap -->
### AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap

linux 7.0.0-43-generic, vk `1989e7f60485d73e`, Warptoad optimizer on, 200 runs. Median of 3 run(s),
peak memory is the max. Every slot carries a message. bb.js WASM startup (compile + CRS) takes another 0.68 s, not in its column.
verify gas is `WarptoadVerifier.verify` sent as a tx of its own, so with the 21k base and the proof's calldata

| tx | witness gen | witness (gz) | bb prove native | peak mem | bb.js prove wasm | peak mem | tx gas | verify gas |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| transfer | 0.43 s | 1,872 KiB (369 KiB) | 1.12 s | 201 MiB | 3.36 s | 768 MiB | 1,444,534 | 904,099 |
| unshield | 0.45 s | 1,872 KiB (370 KiB) | 1.21 s | 199 MiB | 3.46 s | 769 MiB | 1,400,258 | 905,289 |
| swaptoad fill | 0.49 s | 1,872 KiB (501 KiB) | 1.16 s | 203 MiB | 3.40 s | 767 MiB | 1,412,763 | 904,195 |
<!-- /machine -->
