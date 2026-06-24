pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";

/*
 * zkGate — anonymous, compliant allowlist claim circuit.
 *
 * An issuer publishes a Merkle root of approved commitments (the "allowlist").
 * A member proves, in zero knowledge, that they know the (nullifier, secret)
 * pre-image of one leaf in that tree — WITHOUT revealing which leaf — and
 * exposes a one-time `nullifierHash` so the on-chain contract can prevent the
 * same membership from being used twice.
 *
 * The proof is also bound to a public `recipient` field. Because `recipient`
 * is constrained inside the circuit, an observer who sees a valid proof in the
 * mempool cannot re-target the payout to a different address: changing the
 * recipient invalidates the proof. This is the standard anti-front-running
 * protection used by Tornado/Semaphore-style systems.
 *
 *   commitment    = Poseidon(nullifier, secret)   // the tree leaf
 *   nullifierHash = Poseidon(nullifier)           // public, single-use tag
 *
 * Public  inputs : root, nullifierHash, recipient
 * Private inputs : nullifier, secret, pathElements[levels], pathIndices[levels]
 */

// Derives the leaf commitment and the public nullifier hash from the secrets.
template CommitmentHasher() {
    signal input nullifier;
    signal input secret;
    signal output commitment;
    signal output nullifierHash;

    component commitmentHasher = Poseidon(2);
    component nullifierHasher = Poseidon(1);

    commitmentHasher.inputs[0] <== nullifier;
    commitmentHasher.inputs[1] <== secret;

    nullifierHasher.inputs[0] <== nullifier;

    commitment <== commitmentHasher.out;
    nullifierHash <== nullifierHasher.out;
}

// Conditionally swaps the two inputs based on selector `s` (0 or 1).
// s == 0 -> out = [in[0], in[1]]   (current node is the left child)
// s == 1 -> out = [in[1], in[0]]   (current node is the right child)
template DualMux() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;                       // enforce s is boolean
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

// Verifies a Merkle inclusion proof of `leaf` against `root` using Poseidon.
template MerkleTreeChecker(levels) {
    signal input leaf;
    signal input root;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    component selectors[levels];
    component hashers[levels];

    signal levelHashes[levels + 1];
    levelHashes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        selectors[i] = DualMux();
        selectors[i].in[0] <== levelHashes[i];
        selectors[i].in[1] <== pathElements[i];
        selectors[i].s <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== selectors[i].out[0];
        hashers[i].inputs[1] <== selectors[i].out[1];

        levelHashes[i + 1] <== hashers[i].out;
    }

    root === levelHashes[levels];
}

template ZkGate(levels) {
    // Public inputs (order matters: must match the on-chain verifier's IC order).
    signal input root;
    signal input nullifierHash;
    signal input recipient;

    // Private inputs (the witness).
    signal input nullifier;
    signal input secret;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    // 1. Recompute the commitment and the public nullifier hash from secrets,
    //    and enforce the exposed nullifierHash matches.
    component hasher = CommitmentHasher();
    hasher.nullifier <== nullifier;
    hasher.secret <== secret;
    hasher.nullifierHash === nullifierHash;

    // 2. Prove the commitment is a leaf in the published allowlist tree.
    component tree = MerkleTreeChecker(levels);
    tree.leaf <== hasher.commitment;
    tree.root <== root;
    for (var i = 0; i < levels; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }

    // 3. Bind the proof to the recipient. The squaring constraint forces
    //    `recipient` into the constraint system so the proof is non-malleable
    //    with respect to it (a re-targeted proof fails verification).
    signal recipientSquare;
    recipientSquare <== recipient * recipient;
}

// Allowlist depth = 16 levels => up to 65,536 members (anonymity set).
component main {public [root, nullifierHash, recipient]} = ZkGate(16);
