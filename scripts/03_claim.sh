#!/usr/bin/env bash
# zkGate — step 3: generate a membership proof for one allowlist member, bound
# to a recipient, and submit the anonymous on-chain claim.
#
# Usage:
#   MEMBER=2 RECIPIENT=<G...address> CONTRACT=<C...> ./scripts/03_claim.sh
#
# Defaults: MEMBER=2, RECIPIENT=$(stellar keys address recipient),
#           CONTRACT=$(cat build/contract_id.txt)
set -euo pipefail
cd "$(dirname "$0")/.."

SOURCE="${SOURCE:-deployer}"
NETWORK="${NETWORK:-testnet}"
MEMBER="${MEMBER:-2}"
RECIPIENT="${RECIPIENT:-$(stellar keys address recipient)}"
CONTRACT="${CONTRACT:-$(cat build/contract_id.txt)}"
NATIVE=$(stellar contract id asset --asset native --network "$NETWORK")

echo "==> Generating proof for member #$MEMBER bound to $RECIPIENT (client-side)"
node scripts/prove.mjs --member "$MEMBER" --recipient "$RECIPIENT"
node scripts/export_soroban.mjs

node -e "const f=require('./build/fixture.json');const fs=require('fs');fs.writeFileSync('build/proof_arg.json',JSON.stringify(f.proof));fs.writeFileSync('build/nullifier.hex',f.public_signals[1]);"
NULLIFIER=$(cat build/nullifier.hex)

echo "==> Recipient balance BEFORE"
stellar contract invoke --id "$NATIVE" --source "$SOURCE" --network "$NETWORK" -- balance --id "$RECIPIENT"

echo "==> Submitting anonymous claim (proof verified on-chain via BN254)"
stellar contract invoke --id "$CONTRACT" --source "$SOURCE" --network "$NETWORK" -- \
  claim --proof-file-path build/proof_arg.json --nullifier-hash "$NULLIFIER" --recipient "$RECIPIENT"

echo "==> Recipient balance AFTER"
stellar contract invoke --id "$NATIVE" --source "$SOURCE" --network "$NETWORK" -- balance --id "$RECIPIENT"

echo "==> Nullifier spent?"
stellar contract invoke --id "$CONTRACT" --source "$SOURCE" --network "$NETWORK" -- is_spent --nullifier-hash "$NULLIFIER"
