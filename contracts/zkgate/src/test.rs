#![cfg(test)]
extern crate std;

use crate::{Proof, VerificationKey, ZkGate, ZkGateClient};
use serde_json::Value;
use soroban_sdk::{
    crypto::bn254::{Bn254G1Affine, Bn254G2Affine},
    BytesN, Env, Vec,
};

// Real artifacts produced by the off-chain pipeline (scripts/export_soroban.mjs).
const FIXTURE: &str = include_str!("../../../build/fixture.json");

fn bytesn<const N: usize>(env: &Env, s: &str) -> BytesN<N> {
    let v = hex::decode(s).unwrap();
    assert_eq!(v.len(), N, "unexpected byte length");
    let mut a = [0u8; N];
    a.copy_from_slice(&v);
    BytesN::from_array(env, &a)
}

fn g1(env: &Env, s: &str) -> Bn254G1Affine {
    Bn254G1Affine::from_bytes(bytesn::<64>(env, s))
}
fn g2(env: &Env, s: &str) -> Bn254G2Affine {
    Bn254G2Affine::from_bytes(bytesn::<128>(env, s))
}

fn load() -> (Value, Env) {
    (serde_json::from_str(FIXTURE).unwrap(), Env::default())
}

fn build_vk(env: &Env, j: &Value) -> VerificationKey {
    let vkj = &j["vk"];
    let mut ic = Vec::new(env);
    for p in vkj["ic"].as_array().unwrap() {
        ic.push_back(g1(env, p.as_str().unwrap()));
    }
    VerificationKey {
        alpha: g1(env, vkj["alpha"].as_str().unwrap()),
        beta: g2(env, vkj["beta"].as_str().unwrap()),
        gamma: g2(env, vkj["gamma"].as_str().unwrap()),
        delta: g2(env, vkj["delta"].as_str().unwrap()),
        ic,
    }
}

fn build_proof(env: &Env, j: &Value) -> Proof {
    let pj = &j["proof"];
    Proof {
        a: g1(env, pj["a"].as_str().unwrap()),
        b: g2(env, pj["b"].as_str().unwrap()),
        c: g1(env, pj["c"].as_str().unwrap()),
    }
}

fn public_signals(env: &Env, j: &Value) -> Vec<BytesN<32>> {
    let mut sigs = Vec::new(env);
    for s in j["public_signals"].as_array().unwrap() {
        sigs.push_back(bytesn::<32>(env, s.as_str().unwrap()));
    }
    sigs
}

/// THE core test: a real Groth16 proof from the zkGate Circom circuit verifies
/// on-chain using Stellar's native BN254 host functions. This also validates
/// the G1/G2/Fr byte encoding end-to-end.
#[test]
fn real_proof_verifies_on_chain() {
    let (j, env) = load();
    let id = env.register(ZkGate, ());
    let client = ZkGateClient::new(&env, &id);

    let vk = build_vk(&env, &j);
    let proof = build_proof(&env, &j);
    let sigs = public_signals(&env, &j);

    assert!(
        client.verify(&vk, &proof, &sigs),
        "valid proof should verify on-chain"
    );

    // Report the on-chain verification cost.
    env.cost_estimate().budget().print();
}

/// Tampering with any public signal must cause verification to fail.
#[test]
fn tampered_public_signal_fails() {
    let (j, env) = load();
    let id = env.register(ZkGate, ());
    let client = ZkGateClient::new(&env, &id);

    let vk = build_vk(&env, &j);
    let proof = build_proof(&env, &j);
    let mut sigs = public_signals(&env, &j);

    // Flip the recipient signal (index 2) to a different value.
    let bad = bytesn::<32>(
        &env,
        "0000000000000000000000000000000000000000000000000000000000000001",
    );
    sigs.set(2, bad);

    assert!(
        !client.verify(&vk, &proof, &sigs),
        "tampered public signal must not verify"
    );
}

/// A proof with the wrong number of public signals is rejected (IC mismatch).
#[test]
fn wrong_signal_count_fails() {
    let (j, env) = load();
    let id = env.register(ZkGate, ());
    let client = ZkGateClient::new(&env, &id);

    let vk = build_vk(&env, &j);
    let proof = build_proof(&env, &j);
    let mut sigs = public_signals(&env, &j);
    sigs.pop_back(); // now only 2 signals, IC expects 3

    assert!(!client.verify(&vk, &proof, &sigs));
}

// ---------------------------------------------------------------------------
// Full claim flow: token payout, nullifier double-spend prevention, and
// recipient-binding parity between the off-chain proof and the on-chain
// `recipient_field` derivation.
// ---------------------------------------------------------------------------

use soroban_sdk::{contract, contractimpl, testutils::Address as _, Address, Map, String};

// Minimal token implementing just the `transfer`/`balance`/`mint` interface
// that zkGate uses. Avoids Stellar-Asset-Contract trustline semantics that are
// irrelevant to this unit test (the live testnet demo uses the native XLM SAC).
#[contract]
pub struct MockToken;

#[contractimpl]
impl MockToken {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let mut b: Map<Address, i128> = env
            .storage()
            .instance()
            .get(&0u32)
            .unwrap_or(Map::new(&env));
        let cur = b.get(to.clone()).unwrap_or(0);
        b.set(to, cur + amount);
        env.storage().instance().set(&0u32, &b);
    }
    pub fn balance(env: Env, id: Address) -> i128 {
        let b: Map<Address, i128> = env
            .storage()
            .instance()
            .get(&0u32)
            .unwrap_or(Map::new(&env));
        b.get(id).unwrap_or(0)
    }
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let mut b: Map<Address, i128> = env
            .storage()
            .instance()
            .get(&0u32)
            .unwrap_or(Map::new(&env));
        let fb = b.get(from.clone()).unwrap_or(0);
        assert!(fb >= amount, "insufficient balance");
        b.set(from, fb - amount);
        let tb = b.get(to.clone()).unwrap_or(0);
        b.set(to, tb + amount);
        env.storage().instance().set(&0u32, &b);
    }
}

fn setup_token<'a>(env: &Env) -> (Address, MockTokenClient<'a>) {
    let addr = env.register(MockToken, ());
    (addr.clone(), MockTokenClient::new(env, &addr))
}

#[test]
fn full_claim_flow() {
    let (j, env) = load();
    env.mock_all_auths();

    // The fixture was generated with the proof bound to this exact recipient.
    let recipient_str = j["recipient_address"].as_str().unwrap();
    let recipient = Address::from_string(&String::from_str(&env, recipient_str));

    let admin = Address::generate(&env);
    let (token_addr, token) = setup_token(&env);

    // Deploy zkGate and fund it.
    let id = env.register(ZkGate, ());
    let client = ZkGateClient::new(&env, &id);
    let amount: i128 = 100;
    token.mint(&id, &(amount * 10));

    let vk = build_vk(&env, &j);
    let sigs = public_signals(&env, &j);
    let root = sigs.get(0).unwrap(); // public_signals[0]
    let nullifier_hash = sigs.get(1).unwrap(); // public_signals[1]
    let proof = build_proof(&env, &j);

    client.initialize(&admin, &token_addr, &amount, &vk, &root);

    // Parity check: off-chain recipient signal == on-chain derivation.
    let derived = client.recipient_field(&recipient);
    assert_eq!(derived, sigs.get(2).unwrap(), "recipient binding parity");

    // Claim succeeds and pays the bound recipient.
    assert_eq!(token.balance(&recipient), 0);
    client.claim(&proof, &nullifier_hash, &recipient);
    assert_eq!(token.balance(&recipient), amount);
    assert!(client.is_spent(&nullifier_hash));

    // Replaying the same nullifier fails (double-claim prevention).
    let res = client.try_claim(&proof, &nullifier_hash, &recipient);
    assert!(res.is_err(), "second claim with same nullifier must fail");
    assert_eq!(token.balance(&recipient), amount, "no second payout");
}

#[test]
fn claim_with_wrong_recipient_fails() {
    let (j, env) = load();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let (token_addr, token) = setup_token(&env);
    let id = env.register(ZkGate, ());
    let client = ZkGateClient::new(&env, &id);
    let amount: i128 = 100;
    token.mint(&id, &(amount * 10));

    let vk = build_vk(&env, &j);
    let sigs = public_signals(&env, &j);
    let root = sigs.get(0).unwrap();
    let nullifier_hash = sigs.get(1).unwrap();
    let proof = build_proof(&env, &j);
    client.initialize(&admin, &token_addr, &amount, &vk, &root);

    // A different recipient than the one the proof was bound to: the on-chain
    // recipient_field differs, so verification fails (front-running defense).
    let attacker = Address::generate(&env);
    let res = client.try_claim(&proof, &nullifier_hash, &attacker);
    assert!(res.is_err(), "re-targeted proof must fail to verify");
}
