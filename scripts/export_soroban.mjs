// Converts snarkjs Groth16 artifacts (verification_key.json, proof.json,
// public.json) into the byte encoding expected by the BN254 host functions on
// Stellar (Ethereum-compatible: G1 = be(x)||be(y), G2 = be(x.c1)||be(x.c0)||
// be(y.c1)||be(y.c0), Fr = be(32)).
//
//   node scripts/export_soroban.mjs
//
// Writes build/fixture.json (used by the contract's Rust test) and
// build/soroban_inputs.json (hex args for CLI invocation).

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BUILD = path.resolve(__dirname, "..", "build");

const to32 = (x) => {
  let h = BigInt(x).toString(16);
  if (h.length > 64) throw new Error("field element too large");
  return h.padStart(64, "0");
};

// G1: be(x) || be(y)   (64 bytes)
const g1 = (p) => to32(p[0]) + to32(p[1]);

// G2: be(x.c1) || be(x.c0) || be(y.c1) || be(y.c0)   (128 bytes)
// snarkjs stores Fp2 as [c0, c1]; the Ethereum/EIP-197 ordering is (c1, c0).
const g2 = (p) => to32(p[0][1]) + to32(p[0][0]) + to32(p[1][1]) + to32(p[1][0]);

function main() {
  const vk = JSON.parse(fs.readFileSync(path.join(BUILD, "verification_key.json")));
  const proof = JSON.parse(fs.readFileSync(path.join(BUILD, "proof.json")));
  const pub = JSON.parse(fs.readFileSync(path.join(BUILD, "public.json")));

  const fixture = {
    vk: {
      alpha: g1(vk.vk_alpha_1),
      beta: g2(vk.vk_beta_2),
      gamma: g2(vk.vk_gamma_2),
      delta: g2(vk.vk_delta_2),
      ic: vk.IC.map((p) => g1(p)),
    },
    proof: {
      a: g1(proof.pi_a),
      b: g2(proof.pi_b),
      c: g1(proof.pi_c),
    },
    public_signals: pub.map((s) => to32(s)),
  };

  const recipientFile = path.join(BUILD, "recipient.txt");
  if (fs.existsSync(recipientFile)) {
    fixture.recipient_address = fs.readFileSync(recipientFile, "utf8").trim();
  }

  fs.writeFileSync(path.join(BUILD, "fixture.json"), JSON.stringify(fixture, null, 2));
  console.log("Wrote build/fixture.json");
  console.log(`  IC length: ${fixture.vk.ic.length} (expects public signals + 1 = ${pub.length + 1})`);
  console.log(`  public signals: ${fixture.public_signals.length}`);
}

main();
