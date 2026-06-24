/* zkGate browser proving demo.
 * Generates a Groth16 membership proof entirely client-side using snarkjs and
 * the circuit wasm + proving key. The member's (nullifier, secret) never leave
 * the page; only the proof, the Merkle root, the one-time nullifier hash and
 * the recipient binding field are produced for on-chain verification.
 */

// --- Deployed testnet contract (see deployment.json) ----------------------
const CONTRACT = "CA4N4RTHBLSQ3S27UV7OZ3BCPP5LEAMQ7BOMCXHCZJ7UH5GH2KM5PNXY";
const DEFAULT_RECIPIENT = "GDFYJLZ24VOXGXZJ23M234RBSZLZNASWQSP7XSQELINK4UQQKK3BSK4R";

document.getElementById("contractId").textContent = CONTRACT;
const explorer = document.getElementById("explorer");
explorer.href = `https://stellar.expert/explorer/testnet/contract/${CONTRACT}`;

const $ = (id) => document.getElementById(id);
const logEl = $("log");
function log(msg, cls = "") {
  const line = document.createElement("div");
  if (cls) line.className = cls;
  line.textContent = msg;
  logEl.appendChild(line);
}
function resetLog() { logEl.innerHTML = ""; }

// --- byte encoding (matches scripts/export_soroban.mjs and the contract) ---
const to32 = (x) => BigInt(x).toString(16).padStart(64, "0");
const g1 = (p) => to32(p[0]) + to32(p[1]);
const g2 = (p) => to32(p[0][1]) + to32(p[0][0]) + to32(p[1][1]) + to32(p[1][0]);

// recipient field = top 248 bits of sha256(strkey)  (identical on-chain)
async function recipientField(strkey) {
  const enc = new TextEncoder().encode(strkey);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc));
  let hex = "";
  for (let i = 0; i < 31; i++) hex += digest[i].toString(16).padStart(2, "0");
  return BigInt("0x" + hex);
}

let WITNESS = null;

async function boot() {
  WITNESS = await (await fetch("witness_data.json")).json();
  const sel = $("member");
  WITNESS.members.forEach((m) => {
    const o = document.createElement("option");
    o.value = m.index;
    o.textContent = `Member #${m.index}  (commitment in allowlist of ${WITNESS.members.length})`;
    sel.appendChild(o);
  });
  $("recipient").value = DEFAULT_RECIPIENT;
}

async function prove() {
  const btn = $("prove");
  btn.disabled = true;
  $("resultCard").classList.add("hidden");
  resetLog();
  try {
    const idx = parseInt($("member").value, 10);
    const recipientAddr = $("recipient").value.trim();
    if (!/^G[A-Z2-7]{55}$/.test(recipientAddr)) {
      throw new Error("Recipient must be a valid Stellar account address (G...)");
    }
    const m = WITNESS.members.find((x) => x.index === idx);

    log("Deriving recipient binding field (sha256 of address)…");
    const recip = await recipientField(recipientAddr);

    const input = {
      root: WITNESS.root,
      nullifierHash: m.nullifierHash,
      recipient: recip.toString(),
      nullifier: m.nullifier,
      secret: m.secret,
      pathElements: m.pathElements,
      pathIndices: m.pathIndices,
    };

    log("Generating Groth16 proof in your browser (this is the ZK step)…");
    const t0 = performance.now();
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
      input, "zkgate.wasm", "zkgate_final.zkey"
    );
    const dt = ((performance.now() - t0) / 1000).toFixed(2);
    log(`Proof generated in ${dt}s — your secrets never left this page.`, "ok");

    log("Verifying locally against the verification key…");
    const vkey = await (await fetch("verification_key.json")).json();
    const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
    log(ok ? "Local verification OK." : "Local verification FAILED.", ok ? "ok" : "err");

    // Encode for Soroban / build the claim command.
    const sorobanProof = { a: g1(proof.pi_a), b: g2(proof.pi_b), c: g1(proof.pi_c) };
    const nullifierHex = to32(publicSignals[1]);

    $("r-root").textContent = "0x" + to32(publicSignals[0]);
    $("r-null").textContent = "0x" + nullifierHex;
    $("r-recip").textContent = "0x" + to32(publicSignals[2]);
    $("r-verify").innerHTML = ok
      ? '<span style="color:#19c8a0">valid ✓</span>'
      : '<span style="color:#ff6b6b">invalid ✗</span>';

    const cmd =
`stellar contract invoke --id ${CONTRACT} \\
  --source <your-key> --network testnet -- \\
  claim \\
  --proof '${JSON.stringify(sorobanProof)}' \\
  --nullifier-hash ${nullifierHex} \\
  --recipient ${recipientAddr}`;
    $("r-cmd").textContent = cmd;
    $("r-proof").textContent = JSON.stringify(sorobanProof, null, 2);
    $("resultCard").classList.remove("hidden");
    log("Done. The command above will verify this proof on-chain via BN254.", "ok");
  } catch (e) {
    log("Error: " + (e.message || e), "err");
  } finally {
    btn.disabled = false;
  }
}

$("prove").addEventListener("click", prove);
boot();
