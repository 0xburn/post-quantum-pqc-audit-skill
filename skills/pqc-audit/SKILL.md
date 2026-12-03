---
name: pqc-audit
description: Empirically audit any web, API, database, worker, desktop, or mobile stack for Post-Quantum Cryptography (PQC) readiness (X25519MLKEM768, SSH hybrid KEX, runtime OpenSSL/Go/Node/Electron versions, app-layer primitives, secret reuse, and storage/backups) and produce a phased remediation plan.
---

# Post-Quantum Cryptography (PQC) Full-Stack Audit Skill

Use this skill when the user asks to audit their codebase, infrastructure, endpoints, or runtimes for post-quantum cryptography (PQC) readiness, or asks how to prepare their backend/frontend for quantum-resistant cryptography.

## Core Mental Model (Keep Explanations Grounded)

1. **Priority 1 — Key Exchange (Harvest Now, Decrypt Later / HNDL):**
   An adversary can record encrypted TLS/SSH traffic today and decrypt it later with a Cryptographically Relevant Quantum Computer (CRQC). Target: TLS 1.3 hybrid **`X25519MLKEM768`** (NIST FIPS 203 ML-KEM) and SSH **`mlkem768x25519-sha256`** / **`sntrup761x25519-sha512@openssh.com`**.
2. **Already Quantum-Safe — Symmetric & Hashes:**
   Grover's algorithm only halves symmetric key strength. **`AES-256-GCM`**, **`ChaCha20-Poly1305`**, **`HMAC-SHA256`**, **`SHA-256`/`SHA-512`**, **`HKDF`**, and **`Argon2`** are already post-quantum safe. Do **not** recommend replacing them.
3. **Medium-Term — Classical Digital Signatures:**
   `RSA`, `ECDSA`, and `Ed25519` (TLS certs, third-party webhooks, CloudFront signed URLs, code signing) require a live CRQC at verification time to forge. **Never** break third-party webhook verification unilaterally; track vendor migration to **`ML-DSA`** (FIPS 204) / **`SLH-DSA`** (FIPS 205).
4. **The #1 Trap — TLS Is a Two-Sided Handshake:**
   Probing a remote server only proves the *server* supports `X25519MLKEM768`. You **must** also audit every *client runtime* that initiates outbound connections (serverless Node.js, Python workers, ORM engines, Electron apps, reverse proxies).

## Strict Safety Rules

- **NEVER print secrets, API keys, passwords, tokens, or private keys.** When inspecting `.env` files or cloud project settings, print ONLY variable names, key lengths, and non-secret hostnames/URLs.
- **Read-only during audit.** Do not modify production services, database rows, or webhook verifiers during the audit phase.
- **Empirically verify everything.** Do not guess from marketing docs. Probe live endpoints with OpenSSL >= 3.5.0 and inspect actual runtime versions.
- **No unnecessary panic.** Explicitly tell the user if no emergency password resets or downtime are required.

---

## 5-Step Empirical Audit Procedure

### Step 1: Inventory Every Hostname & Cryptographic Surface

1. Inspect `package.json`, `Dockerfile`, deployment configs (`Caddyfile`, `nginx.conf`, Terraform, GitHub Actions, systemd units), and `.env*` files (redacting all secret values).
2. Extract every production host:
   - Public web & API domains
   - Self-hosted reverse proxies / origins
   - Database pooler & direct endpoints (read + write if separate)
   - Managed auth / identity hosts (do **not** assume a vendor's auth host uses the same TLS stack as their DB host!)
   - Object storage buckets (S3 / R2 / GCS / Blob) — remember private browser uploads use **two** connections (API issuing presigned URL + browser PUT to storage host)
   - CDNs (CloudFront / Cloudflare / Fastly)
   - Third-party APIs (Stripe, Resend, Discord, OAuth providers, LLMs)
   - SSH / bastion / worker hosts

### Step 2: Probe Every Live Endpoint for `X25519MLKEM768`

Run `scripts/probe_tls.py` (bundled with this skill) using OpenSSL 3.5+ / 4.x:

```bash
python3 skills/pqc-audit/scripts/probe_tls.py \
  app.example.com \
  origin.example.com \
  bucket.s3.us-west-2.amazonaws.com \
  db-pooler.example.com:5432:postgres
```

For SSH hosts, check the negotiated key exchange algorithm (read-only):

```bash
ssh -vv -o BatchMode=yes -o ConnectTimeout=5 user@host exit 2>&1 | grep -iE "kex: algorithm|cipher:"
```

Record for every host: **Default Group**, **Forced `X25519MLKEM768` (PASS/FAIL)**, and **Owner (You vs. Vendor)**.

### Step 3: Audit Every Client & Proxy Runtime

Check the actual TLS library version of every runtime that terminates or initiates TLS:

| Runtime | Minimum Version for `X25519MLKEM768` | Common Failure Mode |
|---|---|---|
| **OpenSSL (Linux / Python / libpq)** | `OpenSSL 3.5.0+` | Ubuntu 24.04 ships `OpenSSL 3.0.13` -> Python `psycopg`/`boto3`/`requests` silently use classical `X25519`. |
| **Node.js (Vercel / Lambda / Servers)** | `Node 24.x+` (OpenSSL 3.5+) | Node 22.x uses `OpenSSL 3.0.x`. An ORM (e.g., Prisma's Rust engine) may negotiate `X25519MLKEM768` while Node's own `fetch()` / `@aws-sdk` / `pg` cannot. |
| **Go / Caddy Reverse Proxy** | `Go 1.24+` / `Caddy 2.10+` | Ubuntu apt installs Caddy `2.6.2` (pre-Go 1.24). Install from Caddy's official repo instead. |
| **Nginx / Envoy** | Linked with `OpenSSL 3.5+` or `BoringSSL` | Check `nginx -V` and configure `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. |
| **Electron Desktop Apps** | `Electron 35+` (Chromium 134+) + `net.fetch()` | Main-process Node `fetch()` uses Node's OpenSSL instead of Chromium BoringSSL. Use `net.fetch()` or Electron 37+ (Node 24). Also check code signing/notarization. |
| **OpenSSH** | `OpenSSH 9.0+` / `9.9+` | Verify `sntrup761x25519` or `mlkem768x25519` is negotiated. |
| **Mobile (iOS / Android)** | iOS 18+ / Android 14+ (OS native TLS) | Automatic if using OS networking; verify no classical certificate pinning breaks rotation. |

Quick Node runtime check:

```bash
node -e "
const tls = require('tls');
console.log('Node:', process.version, 'OpenSSL:', process.versions.openssl);
const s = tls.connect({ host: 'cloudflare.com', port: 443, servername: 'cloudflare.com', ecdhCurve: 'X25519MLKEM768' }, () => {
  console.log('PASS:', s.getProtocol(), s.getCipher(), s.getEphemeralKeyInfo());
  s.end();
});
s.on('error', e => console.log('FAIL:', e.message));
"
```

### Step 4: Audit Application Crypto, Secrets & Storage

Search the codebase for all cryptographic primitives:

```bash
grep -rnE "createVerify|createSign|createCipher|createDecipher|createHmac|hkdf|crypto\.verify|crypto\.sign|RSA-SHA|Ed25519|ed25519|RS256|ES256|EdDSA" \
  src/ lib/ app/ --include="*.ts" --include="*.tsx" --include="*.js" --include="*.mjs" --include="*.py"
```

Check specifically for:
1. **Asymmetric dependencies:** `Ed25519` / `RSA` webhooks, JWTs, signed URLs (note their TTLs — a 5-minute signed URL has near-zero HNDL/forgery risk).
2. **Secret reuse / blast radius:** Is one root secret (e.g., an auth cookie secret) reused across session cookies, OAuth state, mobile JWTs, and encrypted DB columns? Recommend separate secrets or HKDF domain separation.
3. **Object storage hardening:** Check S3/R2 `PublicAccessBlock`, default encryption (`SSE-S3` AES-256 / `SSE-KMS`), and whether the bucket policy explicitly denies `aws:SecureTransport: false`.
4. **Local / cloud backups:** Check for unencrypted `.sql`, `.sql.gz`, or `.dump` files sitting in the repo or developer disk.

### Step 5: Deliver a Phased, Actionable Report

Present findings in four clean tables/sections:
1. **Live TLS Endpoint Table** (Host, Default Group, `X25519MLKEM768` PASS/FAIL, Owner).
2. **Client Runtime Table** (Runtime, Audited TLS Stack, Offers ML-KEM?, Impact).
3. **App Crypto, Secrets & Storage Table** (Primitive, Posture, Blast-Radius/Hygiene Findings).
4. **Prioritized Remediation & Verification Plan** split explicitly into:
   - **Phase 1 — High-Impact Wins You Control Today** (with exact upgrade & verification commands)
   - **Phase 2 — Client & Worker Runtime Upgrades**
   - **Phase 3 — Secret Separation & Storage Hygiene**
   - **Phase 4 — Vendor-Blocked Watchlist** (with a quarterly re-probe command — no hacky workarounds)
