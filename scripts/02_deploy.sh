#!/usr/bin/env bash
# zkGate — step 2: build + deploy the Soroban contract to testnet, initialize
# it with the circuit's verification key and the allowlist root, and fund it.
#
# Prereqs:
#   - stellar CLI configured with a 'testnet' network and a funded 'deployer'
#     identity:  stellar keys generate deployer --network testnet --fund
#   - An allowlist + a proof have been generated (scripts/03_claim.sh does this,
#     or run: node scripts/allowlist.mjs 8 && node scripts/prove.mjs ... &&
#     node scripts/export_soroban.mjs) so build/fixture.json exists.
set -euo pipefail
cd "$(dirname "$0")/.."

SOURCE="${SOURCE:-deployer}"
NETWORK="${NETWORK:-testnet}"
AMOUNT="${AMOUNT:-10000000}"          # per-claim payout in stroops (1 XLM)
FUND="${FUND:-50000000}"              # amount of XLM to fund the contract with

NATIVE=$(stellar contract id asset --asset native --network "$NETWORK")
echo "Native XLM SAC: $NATIVE"

echo "==> Building contract"
( cd contracts/zkgate && stellar contract build )
WASM=contracts/zkgate/target/wasm32v1-none/release/zkgate.wasm

echo "==> Uploading wasm"
WASM_HASH=$(stellar contract upload --wasm "$WASM" --source "$SOURCE" --network "$NETWORK" | tail -1)
echo "wasm hash: $WASM_HASH"

echo "==> Deploying"
CONTRACT=$(stellar contract deploy --wasm-hash "$WASM_HASH" --source "$SOURCE" --network "$NETWORK" | tail -1)
echo "contract: $CONTRACT"

echo "==> Preparing init args from build/fixture.json"
node -e "const f=require('./build/fixture.json');const fs=require('fs');fs.writeFileSync('build/vk.json',JSON.stringify(f.vk));fs.writeFileSync('build/root.hex',f.public_signals[0]);"
ROOT=$(cat build/root.hex)

echo "==> Initializing"
stellar contract invoke --id "$CONTRACT" --source "$SOURCE" --network "$NETWORK" -- \
  initialize --admin "$SOURCE" --token "$NATIVE" --amount "$AMOUNT" \
  --vk-file-path build/vk.json --root "$ROOT"

echo "==> Funding contract with $FUND stroops"
stellar contract invoke --id "$NATIVE" --source "$SOURCE" --network "$NETWORK" -- \
  transfer --from "$SOURCE" --to "$CONTRACT" --amount "$FUND"

echo "$CONTRACT" > build/contract_id.txt
echo "==> Deployed and initialized. Contract id saved to build/contract_id.txt"
echo "    $CONTRACT"
