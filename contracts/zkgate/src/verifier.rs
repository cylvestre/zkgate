//! Groth16 proof verification over the BN254 (alt_bn128) curve, using the
//! native Stellar host functions exposed through `env.crypto().bn254()`
//! (Protocol 25/26). This mirrors the canonical Groth16 verification equation:
//!
//!   vk_x = IC[0] + Σ pub[i] · IC[i+1]
//!   e(-A, B) · e(alpha, beta) · e(vk_x, gamma) · e(C, delta) == 1
//!
//! Point encodings are Ethereum-compatible (see scripts/export_soroban.mjs):
//!   G1 = be(x) || be(y)                       (64 bytes)
//!   G2 = be(x.c1) || be(x.c0) || be(y.c1) || be(y.c0)   (128 bytes)

use soroban_sdk::{
    contracttype,
    crypto::bn254::{Bn254Fr, Bn254G1Affine, Bn254G2Affine},
    vec, Env, Vec,
};

/// Groth16 verification key for a fixed circuit.
#[contracttype]
#[derive(Clone)]
pub struct VerificationKey {
    pub alpha: Bn254G1Affine,
    pub beta: Bn254G2Affine,
    pub gamma: Bn254G2Affine,
    pub delta: Bn254G2Affine,
    pub ic: Vec<Bn254G1Affine>,
}

/// A Groth16 proof (the three group elements A, B, C).
#[contracttype]
#[derive(Clone)]
pub struct Proof {
    pub a: Bn254G1Affine,
    pub b: Bn254G2Affine,
    pub c: Bn254G1Affine,
}

/// Verifies a Groth16 proof for the given public signals.
///
/// Returns `false` if the IC length does not match `pub_signals.len() + 1`
/// or if the pairing check fails.
pub fn verify_groth16(
    env: &Env,
    vk: &VerificationKey,
    proof: &Proof,
    pub_signals: &Vec<Bn254Fr>,
) -> bool {
    // IC must contain exactly one point per public signal, plus the constant.
    if pub_signals.len() + 1 != vk.ic.len() {
        return false;
    }

    let bn = env.crypto().bn254();

    // vk_x = IC[0] + Σ pub[i] · IC[i+1]
    let mut vk_x = vk.ic.get(0).unwrap();
    for (i, s) in pub_signals.iter().enumerate() {
        let ic = vk.ic.get((i + 1) as u32).unwrap();
        let term = bn.g1_mul(&ic, &s);
        vk_x = bn.g1_add(&vk_x, &term);
    }

    // e(-A, B) · e(alpha, beta) · e(vk_x, gamma) · e(C, delta) == 1
    let neg_a = -proof.a.clone();
    let g1_points: Vec<Bn254G1Affine> =
        vec![env, neg_a, vk.alpha.clone(), vk_x, proof.c.clone()];
    let g2_points: Vec<Bn254G2Affine> = vec![
        env,
        proof.b.clone(),
        vk.beta.clone(),
        vk.gamma.clone(),
        vk.delta.clone(),
    ];

    bn.pairing_check(g1_points, g2_points)
}
