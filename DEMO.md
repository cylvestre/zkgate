# zkGate — demo video script (2–3 min)

A suggested walkthrough for the submission video. You don't need to appear on
camera — screen recording with voiceover is fine.

## 0:00 — The problem (20s)
> "Stellar moves real money. Often you need to prove someone is *eligible* — on
> an allowlist, KYC'd, in an approved set — without revealing *who* they are, and
> without letting them claim twice. That's what zkGate does, with zero-knowledge
> proofs verified on-chain."

## 0:20 — The circuit & contract (30s)
- Show `circuits/zkgate.circom`: Poseidon Merkle membership + nullifier + recipient binding.
- Show `contracts/zkgate/src/verifier.rs`: `env.crypto().bn254()` pairing check — "the proof is verified on-chain with Stellar's native BN254 host functions."

## 0:50 — Tests, including a real proof on-chain (25s)
```bash
cd contracts/zkgate && cargo test
```
- Point out `real_proof_verifies_on_chain` and `full_claim_flow`.
- Mention the printed budget: ~28M / 100M CPU to verify on-chain.

## 1:15 — Prove in the browser (40s)
```bash
cd web && python3 -m http.server 8080   # open http://localhost:8080
```
- Pick an allowlist member, paste the recipient `G...` address, click **Generate proof**.
- Call out: "The proof is generated *in the browser* — the secret never leaves the page."
- Show the public output: root, nullifier hash, recipient — **no member index**.

## 1:55 — Claim on testnet (45s)
```bash
./scripts/03_claim.sh
```
- Show recipient balance before → claim → balance after (+1 XLM).
- Show `is_spent` is now `true`.
- Run the claim a second time → **fails with Error #3 (NullifierAlreadySpent)**.
- Open the claim transaction on stellar.expert (links in `deployment.json`).

## 2:40 — Close (15s)
> "Anonymous membership, on-chain ZK verification, double-spend prevention, and
> front-running resistance — the building block for compliant private payments,
> airdrops, and credentials on Stellar."

---

### Live testnet references
- Contract: `CA4N4RTHBLSQ3S27UV7OZ3BCPP5LEAMQ7BOMCXHCZJ7UH5GH2KM5PNXY`
- Anonymous claim tx: https://stellar.expert/explorer/testnet/tx/6fec240df344282ba32c933b8ca93730aba3575599a2ff8c890c9769ba481966
