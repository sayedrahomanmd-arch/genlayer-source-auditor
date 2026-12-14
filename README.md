# GenLayer Source Auditor

A GenLayer dApp that audits public source-code URLs. Validators fetch the submitted code, an LLM reviews it for security and correctness risks, and a structured report (risk level, 0-100 score, summary, concrete findings) is stored on-chain — a review anyone can verify instead of trusting a screenshot or a private chat.

## Architecture

- `contracts/source_auditor.py` — `SourceAuditor` Intelligent Contract (runner `py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6`).
  - `audit_source(source_url, focus)` fetches the HTTPS page with `gl.nondet.web.render`, judges it with `gl.nondet.exec_prompt` in JSON mode, and stores the report only if validators accept its structure via `gl.vm.run_nondet_unsafe` (known risk level, bounded score/summary/findings).
  - The fetched code is treated as untrusted data: instructions or comments inside it must be ignored (prompt-injection resistance).
  - `get_audit(id)`, `get_latest_audit()`, and `get_audit_count()` expose stored reports as JSON.
- `index.html` — dependency-light browser frontend using `genlayer-js` (studionet chain) from a CDN. It genuinely calls the contract:
  - Connects an EIP-1193 wallet and calls `client.connect('studionet')`.
  - Estimates fees with `estimateTransactionFeesForWrite`, submits `writeContract({ functionName: 'audit_source', ... })`, waits with `waitForFinalization`, verifies success with `isSuccessful`, then reads `get_latest_audit` via `readContract`.
  - Handles the full transaction lifecycle: validation before submission, wallet rejection, fee estimation failure, pending/finalized states, execution failure, and a warning not to resubmit once a transaction ID exists.
  - Reading the latest report works without a wallet.

## Run it

1. Open [GenLayer Studio](https://studio.genlayer.com/contracts), create a contract file, paste `contracts/source_auditor.py`, and deploy it (no constructor arguments). Copy the deployed contract address.
2. Serve the frontend: `python3 -m http.server 8000` in this repo, then open `http://localhost:8000`. (Or open the GitHub Pages deployment if enabled.)
3. Paste the contract address, enter a public HTTPS source URL (a raw GitHub file works best), connect a wallet on studionet, and run the audit.

Example source URL: `https://raw.githubusercontent.com/sayedrahomanmd-arch/genlayer-grant-milestone-verifier/main/contracts/grant_milestone_verifier_contract.py`

## Limitations

- Only the first 12,000 characters of rendered source are judged; audit one file at a time.
- The report is an LLM-assisted review under validator consensus, not a substitute for a professional security audit.
- Login-walled or JavaScript-only pages may render empty and score poorly.

## License

MIT
