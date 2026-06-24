# zkGate — anonymous, compliant allowlist claims on Stellar

> Prove you belong to an approved set — and claim a payout — **without revealing which member you are**, and **without being able to claim twice**. The zero-knowledge proof is verified entirely on-chain inside a Soroban smart contract using Stellar's native BN254 host functions (Protocol 25/26).

Built for **Stellar Hacks: Real-World ZK**.

- **Live contract (testnet):** [`CA4N4RTHBLSQ3S27UV7OZ3BCPP5LEAMQ7BOMCXHCZJ7UH5GH2KM5PNXY`](https://stellar.expert/explorer/testnet/contract/CA4N4RTHBLSQ3S27UV7OZ3BCPP5LEAMQ7BOMCXHCZJ7UH5GH2KM5PNXY)
- **A real anonymous claim, verified on-chain:** [tx `6fec240d…`](https://stellar.expert/explorer/testnet/tx/6fec240df344282ba32c933b8ca93730aba3575599a2ff8c890c9769ba481966)

---

## Why this is real-world ZK

Stellar moves real money: stablecoins, cross-border payments, tokenized assets, institutional settlement. A recurring need in all of those is **proving eligibility without exposing identity**:

- **Compliant / private airdrops & rewards** — distribute to an approved set without publishing who claimed what.
- **Anonymous credentials & access control** — "I am a verified/KYC'd/whitelisted user" without linking the action to your identity.
- **ASP allow-lists for privacy pools** — prove your funds are associated with an approved set (the membership primitive behind compliant privacy systems).

zkGate is the membership-and-nullifier core that all of these share — the same mechanism behind Tornado/Semaphore — implemented end-to-end on Stellar.

## The ZK is load-bearing

The system does not work without the proof. Three properties are enforced cryptographically:

1. **Anonymity.** The proof demonstrates that the claimer knows the secret behind *some* leaf of the published Merkle tree. It never reveals *which* leaf. The on-chain transaction contains no member index — only the root, a nullifier hash, and a recipient binding.
2. **Double-claim prevention.** Each membership derives a deterministic, one-time `nullifierHash = Poseidon(nullifier)`. The contract records spent nullifiers; a second claim with the same membership is rejected on-chain. The link between a nullifier hash and the original commitment stays hidden by the proof.
3. **Front-running resistance.** The proof is bound to a `recipient` field derived **on-chain** from the payout address (`sha256(strkey)` truncated to a BN254 scalar). A bystander who sees a valid proof in the mempool cannot re-target the payout — changing the recipient invalidates the proof.

## How it works

```
                         OFF-CHAIN (client, secrets never leave device)
  ┌───────────────────────────────────────────────────────────────────┐
  │  member secret (nullifier, secret)                                  │
  │     │                                                               │
  │     ├── commitment    = Poseidon(nullifier, secret)  ── leaf ──┐    │
  │     └── nullifierHash  = Poseidon(nullifier)                   │    │
  │                                                                │    │
  │  Merkle path ── proves leaf ∈ allowlist tree (root) ───────────┘    │
  │                                                                     │
  │  Circom circuit  ──►  snarkjs Groth16 (BN254)  ──►  proof (A,B,C)   │
  └───────────────────────────────────────────────────────────────────┘
                         │  proof + public signals
                         ▼          [root, nullifierHash, recipient]
                         ON-CHAIN (Soroban smart contract)
  ┌───────────────────────────────────────────────────────────────────┐
  │  ZkGate.claim(proof, nullifierHash, recipient):                     │
  │    1. reject if nullifierHash already spent                         │
  │    2. recipient_field ← sha256(strkey(recipient))   (binding)       │
  │    3. verify_groth16(vk, proof, [root, nullifierHash, recipient])   │
  │         using env.crypto().bn254()  ← native BN254 host functions   │
  │    4. record nullifierHash as spent                                 │
  │    5. transfer payout token → recipient                             │
  └───────────────────────────────────────────────────────────────────┘
```

### The circuit — [`circuits/zkgate.circom`](circuits/zkgate.circom)

A Circom 2 circuit over BN254 (the same scalar field circomlib's Poseidon is parameterised for):

- `CommitmentHasher` — derives the leaf commitment and the public nullifier hash.
- `MerkleTreeChecker(16)` — Poseidon Merkle inclusion proof (depth 16 ⇒ anonymity set up to 65,536).
- A `recipient` public signal with a squaring constraint to make the proof non-malleable w.r.t. the payout address.

Public inputs (in order): `[root, nullifierHash, recipient]`. ~9,250 R1CS constraints.

### The verifier — [`contracts/zkgate/src/verifier.rs`](contracts/zkgate/src/verifier.rs)

Standard Groth16 verification implemented with Stellar's **BN254** host functions:

```
vk_x = IC[0] + Σ pub[i]·IC[i+1]
e(-A, B) · e(alpha, beta) · e(vk_x, gamma) · e(C, delta) == 1
```

Point encodings are Ethereum-compatible (`G1 = be(x)||be(y)`, `G2 = be(x.c1)||be(x.c0)||be(y.c1)||be(y.c0)`), produced by [`scripts/export_soroban.mjs`](scripts/export_soroban.mjs).

**On-chain cost:** ~27.9M of the 100M CPU instruction budget, ~207 KB memory (pairing ≈ 17.5M, scalar mults ≈ 3.4M). Comfortably affordable thanks to Protocol 25/26's native BN254 primitives.

### The contract — [`contracts/zkgate/src/lib.rs`](contracts/zkgate/src/lib.rs)

`initialize` (store vk + root + token + amount) · `set_root` (admin rotates the allowlist) · `claim` (anonymous, ZK-verified payout) · `is_spent` · `recipient_field` (the binding derivation, also callable off-chain via simulation) · `verify` (generic Groth16 entry point).

## Repository layout

```
circuits/zkgate.circom        the ZK circuit
contracts/zkgate/             Soroban contract (Rust, soroban-sdk 26)
  src/verifier.rs             Groth16-over-BN254 verification
  src/lib.rs                  zkGate logic (claim, nullifiers, payout, binding)
  src/test.rs                 5 tests incl. a real proof verified on-chain
scripts/                      off-chain tooling (Node ESM) + reproducible *.sh
  lib.mjs                     Poseidon, Merkle tree, recipient-field helpers
  allowlist.mjs               generate the demo allowlist
  prove.mjs                   generate a Groth16 membership proof
  export_soroban.mjs          encode vk/proof for the BN254 verifier
  build_web.mjs               assemble the browser proving demo
  01_setup.sh 02_deploy.sh 03_claim.sh   end-to-end reproduction
web/                          client-side proving demo (snarkjs in the browser)
build/                        circuit + proving artifacts (committed for convenience)
data/                         demo allowlist (members.json is demo-only secrets)
deployment.json               live testnet addresses + tx links
```

## Quickstart

### Prerequisites
- [Rust](https://rustup.rs/) + `wasm32v1-none` target, [Stellar CLI](https://developers.stellar.org/docs/tools/cli) ≥ 27
- Node ≥ 18, [circom](https://docs.circom.io/) ≥ 2.1
- `npm install`

### Run the tests (verifies a real proof on-chain, in-VM)
```bash
cd contracts/zkgate && cargo test
```

### Reproduce the circuit + trusted setup
```bash
./scripts/01_setup.sh          # compile circuit, Powers of Tau, Groth16 keys
node scripts/allowlist.mjs 8   # build a demo allowlist of 8 members
```

### Deploy to testnet and claim
```bash
# one-time: a funded identity
stellar keys generate deployer --network testnet --fund
stellar keys generate recipient --network testnet --fund

# generate a proof so build/fixture.json exists, then deploy + claim
node scripts/prove.mjs --member 2 --recipient "$(stellar keys address recipient)"
node scripts/export_soroban.mjs
./scripts/02_deploy.sh         # build, upload, deploy, initialize, fund
./scripts/03_claim.sh          # prove + submit anonymous claim + check balance
```

### Browser proving demo
```bash
node scripts/build_web.mjs
cd web && python3 -m http.server 8080
# open http://localhost:8080 — pick a member, enter a recipient, prove in-browser
```
The page generates the Groth16 proof entirely client-side (your secrets never leave the tab). You can then either:
- **Submit with Freighter** — click *Connect Freighter wallet* (requires the [Freighter](https://www.freighter.app/) extension on testnet), which auto-fills your address as the recipient; *Generate proof*; then *Submit claim on testnet*. The transaction is built, simulated (the proof is verified on-chain via BN254 during simulation), signed in Freighter, and sent. A second attempt with the same membership fails with `NullifierAlreadySpent`.
- **Copy the CLI command** the page prints and run it with the Stellar CLI.

The wallet submission uses `@stellar/stellar-sdk` (contract client) + `@stellar/freighter-api`, loaded from a CDN; the CLI path is the fully scripted/verified one.

## Security notes & honest status

This is a **hackathon proof-of-concept, not audited, not for production / real assets.**

- The **trusted setup** in this repo is a single-contributor Powers-of-Tau + phase-2 ceremony for reproducibility. A real deployment needs a proper multi-party ceremony.
- `data/members.json` contains demo member secrets in the clear so the demo is self-contained. Real members would hold their own secrets.
- The **demo allowlist is small** (8 members) for fast proving; depth-16 supports up to 65,536. Larger sets are a config change (and a larger Powers of Tau).
- Recipient binding uses the address strkey; account addresses are supported in the demo. The `recipient_field` function is exposed so off-chain provers can fetch the exact binding by simulation.
- The committed `build/` artifacts (wasm, zkey, verification key, fixture) are included so `cargo test` and the deploy scripts work without re-running setup.

## Tech & references

- ZK proofs on Stellar — https://developers.stellar.org/docs/build/apps/zk
- Soroban BN254 host functions — https://docs.rs/soroban-sdk/latest/soroban_sdk/_migrating/v25_bn254/index.html
- Reference Groth16 (BLS12-381) verifier — https://github.com/stellar/soroban-examples/tree/main/groth16_verifier
- Circom — https://docs.circom.io/ · snarkjs — https://github.com/iden3/snarkjs · circomlib

## License

MIT — see [LICENSE](LICENSE).
