// Shared off-chain helpers for zkGate: Poseidon hashing, the allowlist Merkle
// tree, and field helpers. Uses the same Poseidon parameters (BN254 scalar
// field) as the circomlib `Poseidon` template used inside the circuit.

import { buildPoseidon } from "circomlibjs";
import crypto from "crypto";

// BN254 scalar field modulus (the field the circuit and snarkjs operate over).
export const FIELD_SIZE =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// Merkle tree depth. Must match `ZkGate(levels)` in circuits/zkgate.circom.
export const LEVELS = 16;

// Deterministic non-zero empty-leaf value (keeps empty slots distinct from a
// commitment that happens to hash to 0).
export const ZERO_VALUE =
  BigInt("0x" + crypto.createHash("sha256").update("zkgate.allowlist.empty.v1").digest("hex")) %
  FIELD_SIZE;

let _poseidon = null;
export async function getPoseidon() {
  if (!_poseidon) _poseidon = await buildPoseidon();
  return _poseidon;
}

// Poseidon hash returning a bigint in the BN254 scalar field.
export async function poseidon(inputs) {
  const p = await getPoseidon();
  const h = p(inputs.map((x) => BigInt(x)));
  return BigInt(p.F.toString(h));
}

// A uniformly random field element (used for member secrets / nullifiers).
export function randomField() {
  let r;
  do {
    r = BigInt("0x" + crypto.randomBytes(32).toString("hex"));
  } while (r >= FIELD_SIZE);
  return r;
}

// commitment = Poseidon(nullifier, secret)  -> the Merkle leaf
// nullifierHash = Poseidon(nullifier)       -> public single-use tag
export async function deriveCommitment(nullifier, secret) {
  const commitment = await poseidon([nullifier, secret]);
  const nullifierHash = await poseidon([nullifier]);
  return { commitment, nullifierHash };
}

// Derive the public `recipient` binding field from a recipient identifier.
// For binding to a Stellar payout address, pass its strkey ("G..."): the
// on-chain contract derives the identical value via sha256(strkey)[0..31], so
// a proof is cryptographically bound to a single recipient.
export function recipientField(recipientId) {
  const digest = crypto.createHash("sha256").update(recipientId, "utf8").digest();
  // Top 31 bytes => 248 bits, guaranteed < BN254 scalar field.
  return BigInt("0x" + digest.subarray(0, 31).toString("hex"));
}

// A fixed-depth Merkle tree over Poseidon with precomputed zero subtrees.
export class MerkleTree {
  constructor(levels = LEVELS) {
    this.levels = levels;
    this.zeros = [];
    this.layers = [];
  }

  async init(leaves = []) {
    // Precompute the hash of an all-empty subtree at each level.
    this.zeros[0] = ZERO_VALUE;
    for (let i = 1; i <= this.levels; i++) {
      this.zeros[i] = await poseidon([this.zeros[i - 1], this.zeros[i - 1]]);
    }
    this.layers[0] = leaves.slice();
    await this.rebuild();
    return this;
  }

  async rebuild() {
    for (let level = 0; level < this.levels; level++) {
      const current = this.layers[level];
      const next = [];
      for (let i = 0; i < current.length; i += 2) {
        const left = current[i];
        const right = i + 1 < current.length ? current[i + 1] : this.zeros[level];
        next.push(await poseidon([left, right]));
      }
      this.layers[level + 1] = next;
    }
  }

  async insert(leaf) {
    this.layers[0].push(BigInt(leaf));
    await this.rebuild();
  }

  get root() {
    const top = this.layers[this.levels];
    return top.length ? top[0] : this.zeros[this.levels];
  }

  // Returns { pathElements, pathIndices } proving membership of leaf at `index`.
  proof(index) {
    const pathElements = [];
    const pathIndices = [];
    let idx = index;
    for (let level = 0; level < this.levels; level++) {
      const isRight = idx % 2;
      const siblingIndex = isRight ? idx - 1 : idx + 1;
      const layer = this.layers[level];
      const sibling = siblingIndex < layer.length ? layer[siblingIndex] : this.zeros[level];
      pathElements.push(sibling);
      pathIndices.push(isRight);
      idx = Math.floor(idx / 2);
    }
    return { pathElements, pathIndices };
  }
}
