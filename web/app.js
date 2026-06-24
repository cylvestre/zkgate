/* zkGate browser proving + claim demo.
 *
 * - Generates a Groth16 membership proof entirely client-side using snarkjs and
 *   the circuit wasm + proving key. The member's (nullifier, secret) never leave
 *   this page.
 * - Optionally connects the Freighter wallet to build, sign and submit the
 *   `claim` transaction to Stellar testnet, where the proof is verified on-chain
 *   via the native BN254 host functions. A copy-paste CLI command is always
 *   shown as a fallback.
 *
 * Requires the Freighter browser extension for the wallet flow.
 */

import { isConnected, requestAccess, signTransaction } from "https://esm.sh/@stellar/freighter-api@4";
import * as Stellar from "https://esm.sh/@stellar/stellar-sdk@13";

// --- Deployed testnet config (see deployment.json) ------------------------
const CONTRACT = "CA4N4RTHBLSQ3S27UV7OZ3BCPP5LEAMQ7BOMCXHCZJ7UH5GH2KM5PNXY";
const DEFAULT_RECIPIENT = "GDFYJLZ24VOXGXZJ23M234RBSZLZNASWQSP7XSQELINK4UQQKK3BSK4R";
const RPC_URL = "https://soroban-testnet.stellar.org";
const NETWORK = Stellar.Networks.TESTNET;

document.getElementById("contractId").textContent = CONTRACT;
const explorer = document.getElementById("explorer");
explorer.href = `https://stellar.expert/explorer/testnet/contract/${CONTRACT}`;

const $ = (id) => document.getElementById(id);
function logTo(el, msg, cls = "") {
  const line = document.createElement("div");
  if (cls) line.className = cls;
  line.textContent = msg;
  el.appendChild(line);
}
const log = (m, c) => logTo($("log"), m, c);
const slog = (m, c) => logTo($("submitLog"), m, c);

// --- byte encoding (matches scripts/export_soroban.mjs and the contract) ---
const to32 = (x) => BigInt(x).toString(16).padStart(64, "0");
const g1 = (p) => to32(p[0]) + to32(p[1]);
const g2 = (p) => to32(p[0][1]) + to32(p[0][0]) + to32(p[1][1]) + to32(p[1][0]);
const hexToBytes = (h) => Uint8Array.from(h.match(/../g).map((b) => parseInt(b, 16)));

// recipient field = top 248 bits of sha256(strkey)  (identical on-chain)
async function recipientField(strkey) {
  const enc = new TextEncoder().encode(strkey);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc));
  let hex = "";
  for (let i = 0; i < 31; i++) hex += digest[i].toString(16).padStart(2, "0");
  return BigInt("0x" + hex);
}

let WITNESS = null;
let WALLET = null; // connected address
let LAST = null; // { sorobanProof, nullifierHex, recipientAddr }

async function boot() {
  WITNESS = await (await fetch("witness_data.json")).json();
  const sel = $("member");
  WITNESS.members.forEach((m) => {
    const o = document.createElement("option");
    o.value = m.index;
    o.textContent = `Member #${m.index}  (one of ${WITNESS.members.length} in the allowlist)`;
    sel.appendChild(o);
  });
  $("recipient").value = DEFAULT_RECIPIENT;
}

// ---------------------------------------------------------------------------
// Wallet
// ---------------------------------------------------------------------------
async function connectWallet() {
  try {
    const conn = await isConnected();
    if (conn && conn.isConnected === false) {
      throw new Error("Freighter extension not detected. Install it from freighter.app.");
    }
    const access = await requestAccess();
    const address = access && access.address ? access.address : access;
    if (!address || (access && access.error)) {
      throw new Error((access && access.error) || "Access denied in Freighter.");
    }
    WALLET = address;
    $("walletStatus").innerHTML =
      `Connected: <span class="v">${address.slice(0, 6)}…${address.slice(-6)}</span>`;
    $("recipient").value = address; // claim to yourself by default
    if (LAST) $("submit").disabled = false;
  } catch (e) {
    $("walletStatus").innerHTML = `<span class="err">${e.message || e}</span>`;
  }
}

async function freighterSign(xdr, opts) {
  const res = await signTransaction(xdr, {
    networkPassphrase: NETWORK,
    address: WALLET,
    ...(opts || {}),
  });
  // v3+ returns { signedTxXdr, signerAddress }; older returns a raw string.
  if (typeof res === "string") return { signedTxXdr: res, signerAddress: WALLET };
  return res;
}

// ---------------------------------------------------------------------------
// Prove
// ---------------------------------------------------------------------------
async function prove() {
  const btn = $("prove");
  btn.disabled = true;
  $("resultCard").classList.add("hidden");
  $("log").innerHTML = "";
  $("submitLog").innerHTML = "";
  $("submit").disabled = true;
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
    const { proof, publicSignals } = await window.snarkjs.groth16.fullProve(
      input, "zkgate.wasm", "zkgate_final.zkey"
    );
    const dt = ((performance.now() - t0) / 1000).toFixed(2);
    log(`Proof generated in ${dt}s — your secrets never left this page.`, "ok");

    log("Verifying locally against the verification key…");
    const vkey = await (await fetch("verification_key.json")).json();
    const ok = await window.snarkjs.groth16.verify(vkey, publicSignals, proof);
    log(ok ? "Local verification OK." : "Local verification FAILED.", ok ? "ok" : "err");

    const sorobanProof = { a: g1(proof.pi_a), b: g2(proof.pi_b), c: g1(proof.pi_c) };
    const nullifierHex = to32(publicSignals[1]);
    LAST = { sorobanProof, nullifierHex, recipientAddr };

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
    $("submit").disabled = !WALLET;
    log("Done. Submit with Freighter below, or run the command above.", "ok");
  } catch (e) {
    log("Error: " + (e.message || e), "err");
  } finally {
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Submit claim on-chain via Freighter
// ---------------------------------------------------------------------------
async function submitClaim() {
  const btn = $("submit");
  btn.disabled = true;
  $("submitLog").innerHTML = "";
  try {
    if (!WALLET) throw new Error("Connect Freighter first.");
    if (!LAST) throw new Error("Generate a proof first.");

    slog("Loading contract spec from testnet…");
    const client = await Stellar.contract.Client.from({
      contractId: CONTRACT,
      rpcUrl: RPC_URL,
      networkPassphrase: NETWORK,
      publicKey: WALLET,
      signTransaction: freighterSign,
    });

    slog("Building + simulating claim transaction…");
    const tx = await client.claim({
      proof: {
        a: hexToBytes(LAST.sorobanProof.a),
        b: hexToBytes(LAST.sorobanProof.b),
        c: hexToBytes(LAST.sorobanProof.c),
      },
      nullifier_hash: hexToBytes(LAST.nullifierHex),
      recipient: LAST.recipientAddr,
    });

    slog("Proof verified in simulation. Requesting signature in Freighter…");
    const sent = await tx.signAndSend();
    const hash =
      (sent.getTransactionResponse && sent.getTransactionResponse.txHash) ||
      (sent.sendTransactionResponse && sent.sendTransactionResponse.hash) ||
      sent.hash;

    slog("Claim submitted and verified on-chain via BN254. ✓", "ok");
    if (hash) {
      const a = document.createElement("a");
      a.href = `https://stellar.expert/explorer/testnet/tx/${hash}`;
      a.target = "_blank";
      a.textContent = "View transaction on stellar.expert";
      $("submitLog").appendChild(a);
    }
  } catch (e) {
    const msg = (e && (e.message || e.toString())) || "unknown error";
    slog("Error: " + msg, "err");
    if (/#3|NullifierAlreadySpent/i.test(msg)) {
      slog("This membership has already claimed — double-spend prevented on-chain.", "warn");
    }
  } finally {
    btn.disabled = false;
  }
}

$("connect").addEventListener("click", connectWallet);
$("prove").addEventListener("click", prove);
$("submit").addEventListener("click", submitClaim);
boot();
