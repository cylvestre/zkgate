// Builds a demo allowlist: generates member secrets, computes their Poseidon
// commitments, assembles the Merkle tree, and writes the artifacts.
//
//   node scripts/allowlist.mjs [numMembers]
//
// Writes:
//   data/members.json    - per-member secrets (KEEP PRIVATE; demo only)
//   data/allowlist.json  - public { root, levels, commitments[] }

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { MerkleTree, deriveCommitment, randomField, LEVELS } from "./lib.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DATA = path.join(ROOT, "data");

async function main() {
  const n = parseInt(process.argv[2] || "8", 10);
  fs.mkdirSync(DATA, { recursive: true });

  const members = [];
  const commitments = [];
  for (let i = 0; i < n; i++) {
    const nullifier = randomField();
    const secret = randomField();
    const { commitment, nullifierHash } = await deriveCommitment(nullifier, secret);
    members.push({
      index: i,
      nullifier: nullifier.toString(),
      secret: secret.toString(),
      commitment: commitment.toString(),
      nullifierHash: nullifierHash.toString(),
    });
    commitments.push(commitment);
  }

  const tree = new MerkleTree(LEVELS);
  await tree.init(commitments);

  const allowlist = {
    levels: LEVELS,
    root: tree.root.toString(),
    commitments: commitments.map((c) => c.toString()),
  };

  fs.writeFileSync(path.join(DATA, "members.json"), JSON.stringify(members, null, 2));
  fs.writeFileSync(path.join(DATA, "allowlist.json"), JSON.stringify(allowlist, null, 2));

  console.log(`Generated allowlist with ${n} members`);
  console.log(`Merkle root: ${allowlist.root}`);
  console.log(`Wrote data/members.json and data/allowlist.json`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
