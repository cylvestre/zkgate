// Assembles the static web/ proving demo: copies the snarkjs browser bundle,
// the circuit wasm, the proving + verification keys, and precomputes each demo
// member's Merkle witness so the browser can generate proofs entirely
// client-side (no Poseidon needed in the page; secrets never leave the device).
//
//   node scripts/build_web.mjs

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { MerkleTree, LEVELS } from "./lib.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const WEB = path.join(ROOT, "web");
const BUILD = path.join(ROOT, "build");
const DATA = path.join(ROOT, "data");

fs.mkdirSync(WEB, { recursive: true });

const copy = (from, to) => {
  fs.copyFileSync(from, path.join(WEB, to));
  console.log(`copied ${to}`);
};

copy(path.join(ROOT, "node_modules", "snarkjs", "build", "snarkjs.min.js"), "snarkjs.min.js");
copy(path.join(BUILD, "zkgate_js", "zkgate.wasm"), "zkgate.wasm");
copy(path.join(BUILD, "zkgate_final.zkey"), "zkgate_final.zkey");
copy(path.join(BUILD, "verification_key.json"), "verification_key.json");

const members = JSON.parse(fs.readFileSync(path.join(DATA, "members.json")));
const allowlist = JSON.parse(fs.readFileSync(path.join(DATA, "allowlist.json")));

const tree = new MerkleTree(LEVELS);
await tree.init(allowlist.commitments.map((c) => BigInt(c)));

const witness = {
  root: allowlist.root,
  levels: LEVELS,
  members: members.map((m) => {
    const { pathElements, pathIndices } = tree.proof(m.index);
    return {
      index: m.index,
      nullifier: m.nullifier,
      secret: m.secret,
      nullifierHash: m.nullifierHash,
      pathElements: pathElements.map((x) => x.toString()),
      pathIndices: pathIndices.map((x) => x.toString()),
    };
  }),
};

fs.writeFileSync(path.join(WEB, "witness_data.json"), JSON.stringify(witness, null, 2));
console.log(`wrote witness_data.json (${witness.members.length} members, root ${allowlist.root})`);
