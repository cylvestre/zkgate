// Generates a zkGate membership proof for one member, bound to a recipient.
//
//   node scripts/prove.mjs --member <index> --recipient <stellar-address-or-id>
//
// Reads:  data/members.json, data/allowlist.json, build/zkgate_js/zkgate.wasm,
//         build/zkgate_final.zkey
// Writes: build/proof.json, build/public.json, build/input.json

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import * as snarkjs from "snarkjs";
import { MerkleTree, recipientField, LEVELS } from "./lib.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DATA = path.join(ROOT, "data");
const BUILD = path.join(ROOT, "build");

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
}

async function main() {
  const memberIndex = parseInt(arg("member", "0"), 10);
  const recipientId = arg("recipient", "GDEMO_RECIPIENT_PLACEHOLDER");

  const members = JSON.parse(fs.readFileSync(path.join(DATA, "members.json")));
  const allowlist = JSON.parse(fs.readFileSync(path.join(DATA, "allowlist.json")));
  const member = members[memberIndex];
  if (!member) throw new Error(`No member at index ${memberIndex}`);

  // Rebuild the tree from the public commitments to derive the membership path.
  const tree = new MerkleTree(LEVELS);
  await tree.init(allowlist.commitments.map((c) => BigInt(c)));
  const { pathElements, pathIndices } = tree.proof(memberIndex);

  if (tree.root.toString() !== allowlist.root) {
    throw new Error("Rebuilt root does not match published allowlist root");
  }

  const recipient = recipientField(recipientId);

  const input = {
    root: allowlist.root,
    nullifierHash: member.nullifierHash,
    recipient: recipient.toString(),
    nullifier: member.nullifier,
    secret: member.secret,
    pathElements: pathElements.map((x) => x.toString()),
    pathIndices: pathIndices.map((x) => x.toString()),
  };

  fs.writeFileSync(path.join(BUILD, "input.json"), JSON.stringify(input, null, 2));

  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    input,
    path.join(BUILD, "zkgate_js", "zkgate.wasm"),
    path.join(BUILD, "zkgate_final.zkey")
  );

  fs.writeFileSync(path.join(BUILD, "proof.json"), JSON.stringify(proof, null, 2));
  fs.writeFileSync(path.join(BUILD, "public.json"), JSON.stringify(publicSignals, null, 2));
  fs.writeFileSync(path.join(BUILD, "recipient.txt"), recipientId);

  console.log(`Proof generated for member #${memberIndex}, recipient="${recipientId}"`);
  console.log(`Public signals [root, nullifierHash, recipient]:`);
  console.log(JSON.stringify(publicSignals, null, 2));

  // Local sanity check against the verification key.
  const vKey = JSON.parse(fs.readFileSync(path.join(BUILD, "verification_key.json")));
  const ok = await snarkjs.groth16.verify(vKey, publicSignals, proof);
  console.log(`Local snarkjs verification: ${ok ? "OK" : "FAILED"}`);
  process.exit(ok ? 0 : 2);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
