# Benchmarks

Written by `pnpm bench` (scripts/bench.ts), don't edit by hand. Build, circuit and gas are rewritten on every run, a
machine's section only when the bench runs on that machine.

## Build

solc 0.8.28+commit.7893614a, evm cancun, Warptoad optimizer on, 200 runs

| contract | runtime | of EIP-170 | initcode | of EIP-3860 | optimizer |
| --- | ---: | ---: | ---: | ---: | --- |
| WarptoadVerifier | 16,314 | 66.4% | 16,342 | 33.2% | on, 200 runs |
| WrapperFactory | 10,437 | 42.5% | 11,811 | 24.0% | on, 200 runs |
| Warptoad | 9,427 | 38.4% | 10,069 | 20.5% | on, 200 runs |
| WrapperERC20 | 2,367 | 9.6% | 3,228 | 6.6% | on, 200 runs |
| ChainConfig | 1,282 | 5.2% | 2,817 | 5.7% | on, 200 runs |
| TokenMetadata | 85 | 0.3% | 135 | 0.3% | on, 200 runs |

## Circuit

CIRCUIT_SIZE 4, MAX_TREE_DEPTH 40. nargo 1.0.0-beta.22, bb 5.0.0-nightly.20260523,
bb.js 5.0.0-nightly.20260525, noir_js 1.0.0-beta.22

| ACIR opcodes | gates | padded to | gates left before 2^17 | gates to cut for 2^15 | proof | public inputs | vk hash |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 17,932 | 55,820 | 65,536 | 9,711 | 23,057 | 8,768 bytes | 44 | `1d9511aa5bee86ee` |

23,057 gates less till ~2x shorter proof time.

9,711 gates more till ~2x longer proof time.

## Gas

Hardhat chain, every tx the bench sent. The private txs are also in the machine tables, next to their proofs

| tx | gas |
| --- | ---: |
| transactPrivate: transfer | 1,420,203 |
| transactPrivate: unshield | 1,375,963 |
| transactPrivate: swaptoad fill | 1,388,540 |
| deploy Warptoad | 2,205,889 |
| deploy WarptoadVerifier | 3,579,811 |
| deploy WrapperFactory | 2,455,782 |
| shield (with an encrypted note) | 242,412 |
| unwrap | 75,450 |
| wrap, first time (deploys the wrapper) | 862,848 |

## Machines

<!-- machine: AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap -->
### AMD Ryzen 7 5800H with Radeon Graphics · 16 threads · 14.5 GiB RAM · 4.0 GiB swap

linux 7.0.0-43-generic, vk `1d9511aa5bee86ee`, Warptoad optimizer on, 200 runs. Median of 3 run(s),
peak memory is the max. Every slot carries a message. bb.js WASM startup (compile + CRS) takes another 0.56 s, not in its column.
verify gas is `WarptoadVerifier.verify` sent as a tx of its own, so with the 21k base and the proof's calldata

| tx | witness gen | witness (gz) | bb prove native | peak mem | bb.js prove wasm | peak mem | tx gas | verify gas |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| transfer | 0.18 s | 665 KiB (203 KiB) | 0.63 s | 111 MiB | 1.86 s | 658 MiB | 1,420,203 | 880,816 |
| unshield | 0.18 s | 665 KiB (204 KiB) | 0.67 s | 111 MiB | 1.91 s | 659 MiB | 1,375,963 | 881,911 |
| swaptoad fill | 0.20 s | 665 KiB (333 KiB) | 0.70 s | 111 MiB | 2.02 s | 658 MiB | 1,388,540 | 880,936 |
<!-- /machine -->
