#!/usr/bin/env bash
# zkGate — step 1: compile the circuit and run the Groth16 trusted setup.
# Reproduces everything in build/ from circuits/zkgate.circom.
#
# Requirements: circom 2.x, node + npm deps (npm install), ~1 min.
set -euo pipefail
cd "$(dirname "$0")/.."

POT_POWER=14   # 2^14 = 16384 constraints capacity (circuit ~9.3k)

echo "==> Compiling circuit"
circom circuits/zkgate.circom --r1cs --wasm --sym -o build

cd build
echo "==> Powers of Tau (phase 1)"
npx snarkjs powersoftau new bn128 "$POT_POWER" pot_0000.ptau -v
npx snarkjs powersoftau contribute pot_0000.ptau pot_0001.ptau \
  --name="zkgate-contrib-1" -e="zkgate hackathon $(date +%s)"
npx snarkjs powersoftau prepare phase2 pot_0001.ptau pot_final.ptau -v

echo "==> Groth16 setup (phase 2)"
npx snarkjs groth16 setup zkgate.r1cs pot_final.ptau zkgate_0000.zkey
npx snarkjs zkey contribute zkgate_0000.zkey zkgate_final.zkey \
  --name="zkgate-key-1" -e="zkgate phase2 $(date +%s)"
npx snarkjs zkey export verificationkey zkgate_final.zkey verification_key.json

echo "==> Done. Verification key at build/verification_key.json"
