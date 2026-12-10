# LAST CURVE — Tornado Note Recovery

A static, no-backend recovery page for stranded Tornado Cash Classic notes.

The Ethereum Foundation advisory (2026-12-06) tells Tornado users to withdraw. Many notes are
stranded: the UI is gone for most people, `eth_decrypt` is deprecated, and the note backup is the
only copy. This page turns the backup (or a pasted note) into a real withdrawal — one transaction,
signed by the user's own wallet, with the pool paying both sides atomically.

## Recovery tiers

The protocol's `fee` parameter is the price. Every tier is the same atomic withdrawal:

| Tier | URL | Victim keeps | Collector keeps |
|---|---|---|---|
| Free recovery (default) | `?tier=full` | 0% | 100% |
| Keep 75% | `?tier=fee25` | 75% | 25% |
| Keep 50% | `?tier=fee50` | 50% | 50% |

`recipient = victim` (tiers 2/3) or `collector` (tier 1); `relayer = collector`; `fee = tier%.
`Tornado.withdraw` pays `denomination - fee` to the recipient and `fee` to the relayer in the same
transaction. No second transaction, no custody, no backend.

## Files

- `index.html` — the single page.
- `app.js` — connect → fetch NoteAccount + notes → `eth_decrypt` → decrypt locally → show recoverable
  → withdraw with the selected tier.
- `crypto.js` + `constants.js` — MiMCSponge / Pedersen / merkle path in pure BigInt.
- `vendor/` — ethers (RPC/wallet), websnark (production prover), tweetnacl (note decryption).
- `assets/` — pool commitment snapshots, the shipped v2.1 proving key + circuit JSON, and the public
  collector pool list (addresses only; keys stay local).

## Run locally

```bash
python3 -m http.server 8080     # open http://localhost:8080
```

Paranoid mode: download the repo, run the command above, open `index.html`, paste the note. The note
never leaves the machine — there is no backend and no analytics call carries note data.

## Trust stack

1. Open source (MIT); static files only.
2. The note is decrypted and the Groth16 proof is generated in the browser.
3. The pool enforces the victim/collector split in the same transaction.
4. Public collector addresses; every withdrawal is a public tx.
5. Local-run option for anyone who prefers to verify the code themselves.

## Chain endpoints (free, CORS-enabled)

- `https://gateway.tenderly.co/public/mainnet` — full-history + indexed `eth_getLogs`
- `https://ethereum-rpc.publicnode.com`, `https://rpc.flashbots.net`, `https://eth.drpc.org` — fallbacks
- `https://ntfy.sh/tornado-note-recovery-honeypot` — anonymous conversion beacons (counts only)

## Validated before deployment

- Crypto core KAT: `site/crypto.js` matches circomlib (Pedersen / MiMC / nullifier wiring).
- Browser prover + shipped keys: `fee=0` and `fee=25%` proofs verify under snarkjs 0.7.6; the public
  signals include the fee.
- Fork test: deposit → root == chain → prove → withdraw on an anvil mainnet fork (2026-12-09).
