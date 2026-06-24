#![no_std]

//! # zkGate — anonymous, compliant allowlist claims on Stellar
//!
//! An issuer publishes a Merkle root of approved member commitments (the
//! "allowlist") and funds this contract with a token. A member can then claim
//! a payout by submitting a Groth16 zero-knowledge proof that they know the
//! secret behind one leaf of that tree — **without revealing which leaf**.
//!
//! The ZK proof is load-bearing in three ways:
//!   1. *Anonymity*: the proof reveals membership in the set, not identity.
//!   2. *Double-claim prevention*: each proof exposes a one-time `nullifierHash`
//!      that the contract records; the same membership can never claim twice.
//!   3. *Front-running resistance*: the proof is bound to a `recipient` field
//!      derived on-chain from the payout address, so a proof observed in the
//!      mempool cannot be re-targeted to a different address.
//!
//! Proof verification runs entirely on-chain using Stellar's native BN254
//! host functions (see `verifier.rs`).

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::bn254::Bn254Fr,
    token, vec, Address, Bytes, BytesN, Env, String, Vec, U256,
};

mod verifier;
pub use verifier::{verify_groth16, Proof, VerificationKey};

/// Emitted when an anonymous claim succeeds. The nullifier hash is indexed so
/// downstream systems can track spent memberships; the claimer's identity is
/// never revealed.
#[contractevent(topics = ["claim"])]
#[derive(Clone)]
pub struct ClaimEvent {
    #[topic]
    pub nullifier_hash: BytesN<32>,
    pub recipient: Address,
    pub amount: i128,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    NullifierAlreadySpent = 3,
    InvalidProof = 4,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Token,
    Amount,
    Vk,
    Root,
    Nullifier(BytesN<32>),
}

#[contract]
pub struct ZkGate;

#[contractimpl]
impl ZkGate {
    /// One-time setup. Stores the verification key for the zkGate circuit, the
    /// initial allowlist Merkle root, the payout token, and the per-claim
    /// amount. The contract must be separately funded with the token.
    pub fn initialize(
        env: Env,
        admin: Address,
        token: Address,
        amount: i128,
        vk: VerificationKey,
        root: BytesN<32>,
    ) -> Result<(), Error> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(Error::AlreadyInitialized);
        }
        admin.require_auth();
        let s = env.storage().instance();
        s.set(&DataKey::Admin, &admin);
        s.set(&DataKey::Token, &token);
        s.set(&DataKey::Amount, &amount);
        s.set(&DataKey::Vk, &vk);
        s.set(&DataKey::Root, &root);
        Ok(())
    }

    /// Admin-only: rotate the allowlist Merkle root (e.g. when members are
    /// added or an ASP updates the allow/deny set).
    pub fn set_root(env: Env, root: BytesN<32>) -> Result<(), Error> {
        let admin: Address = Self::require_init(&env)?;
        admin.require_auth();
        env.storage().instance().set(&DataKey::Root, &root);
        Ok(())
    }

    /// Anonymously claim the payout by proving allowlist membership.
    ///
    /// `proof`          - the Groth16 proof
    /// `nullifier_hash` - the public single-use tag (Poseidon(nullifier))
    /// `recipient`      - where the payout is sent; the proof is bound to it
    pub fn claim(
        env: Env,
        proof: Proof,
        nullifier_hash: BytesN<32>,
        recipient: Address,
    ) -> Result<(), Error> {
        let _admin: Address = Self::require_init(&env)?;

        // Reject reused nullifiers (double-claim prevention).
        let nk = DataKey::Nullifier(nullifier_hash.clone());
        if env.storage().persistent().has(&nk) {
            return Err(Error::NullifierAlreadySpent);
        }

        // Reconstruct the public signals in the circuit's declared order:
        // [root, nullifierHash, recipient].
        let root: BytesN<32> = env.storage().instance().get(&DataKey::Root).unwrap();
        let recipient_fr_bytes = Self::recipient_field(env.clone(), recipient.clone());
        let pub_signals: Vec<Bn254Fr> = vec![
            &env,
            fr_from_bytes32(&env, &root),
            fr_from_bytes32(&env, &nullifier_hash),
            fr_from_bytes32(&env, &recipient_fr_bytes),
        ];

        // Verify the proof on-chain against the stored verification key.
        let vk: VerificationKey = env.storage().instance().get(&DataKey::Vk).unwrap();
        if !verify_groth16(&env, &vk, &proof, &pub_signals) {
            return Err(Error::InvalidProof);
        }

        // Record the nullifier so this membership cannot claim again.
        env.storage().persistent().set(&nk, &true);

        // Release the payout from the contract's balance to the recipient.
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let amount: i128 = env.storage().instance().get(&DataKey::Amount).unwrap();
        token::TokenClient::new(&env, &token_addr).transfer(
            &env.current_contract_address(),
            &recipient,
            &amount,
        );

        ClaimEvent {
            nullifier_hash,
            recipient,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Returns true if the given nullifier has already been used to claim.
    pub fn is_spent(env: Env, nullifier_hash: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::Nullifier(nullifier_hash))
    }

    /// Deterministically derive the `recipient` public-input field from a
    /// payout address: sha256(strkey(address)) truncated to the top 248 bits
    /// so the result is always a valid BN254 scalar. The strkey ("G.../C...")
    /// is the canonical, environment-independent representation, so off-chain
    /// proving derives the identical field and proofs are cryptographically
    /// bound to a single recipient. Off-chain code may also call this via
    /// simulation to fetch the exact field.
    pub fn recipient_field(env: Env, recipient: Address) -> BytesN<32> {
        let s: String = recipient.to_string();
        let len = s.len() as usize;
        let mut sbuf = [0u8; 64];
        s.copy_into_slice(&mut sbuf[..len]);
        let bytes = Bytes::from_slice(&env, &sbuf[..len]);
        let digest: BytesN<32> = env.crypto().sha256(&bytes).into();
        let d = digest.to_array();
        // Prepend a zero byte and keep the leading 31 bytes => < field size.
        let mut buf = [0u8; 32];
        buf[1..32].copy_from_slice(&d[0..31]);
        BytesN::from_array(&env, &buf)
    }

    /// Generic Groth16 verification entry point (used in tests and as a public
    /// utility). Verifies `proof` for explicit `pub_signals`.
    pub fn verify(
        env: Env,
        vk: VerificationKey,
        proof: Proof,
        pub_signals: Vec<BytesN<32>>,
    ) -> bool {
        let mut frs: Vec<Bn254Fr> = Vec::new(&env);
        for b in pub_signals.iter() {
            frs.push_back(fr_from_bytes32(&env, &b));
        }
        verify_groth16(&env, &vk, &proof, &frs)
    }

    pub fn get_root(env: Env) -> BytesN<32> {
        env.storage().instance().get(&DataKey::Root).unwrap()
    }
    pub fn get_amount(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::Amount).unwrap()
    }
    pub fn get_token(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Token).unwrap()
    }

    fn require_init(env: &Env) -> Result<Address, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(Error::NotInitialized)
    }
}

/// Interpret a 32-byte big-endian buffer as a BN254 scalar field element.
fn fr_from_bytes32(env: &Env, b: &BytesN<32>) -> Bn254Fr {
    let bytes: Bytes = b.clone().into();
    let u = U256::from_be_bytes(env, &bytes);
    u.into()
}

mod test;
