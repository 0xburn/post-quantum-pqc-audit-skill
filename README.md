# Post-Quantum Cryptography (PQC) Audit Skill

An agent skill (`SKILL.md`) and read-only TLS prober (`probe_tls.py`) that lets coding agents (**Claude Code, Codex, Cursor, Antigravity, OpenCode**) empirically audit any modern web, API, database, worker, desktop, or mobile stack for **Post-Quantum Cryptography (PQC)** readiness — and produce a concrete, prioritized migration plan.

> **Read-only audit guide:** This skill inspects live endpoints and runtimes without modifying production services. Always test runtime/proxy upgrades in staging before rolling out to production.

---

## Why This Exists

When post-quantum advisories drop, most developers either panic over things that are already safe (`AES-256`, `HMAC-SHA256`) or only run `openssl s_client` on their main domain and call it a day.

**The #1 trap engineers miss:** TLS is a **two-sided handshake**. Even when your cloud edge, S3 bucket, CDN, and managed Postgres pooler already support hybrid **`X25519MLKEM768`**, your own **outbound client runtimes** (Vercel Node 22 / OpenSSL 3.0, Ubuntu 24.04 Python OpenSSL 3.0, older Electron desktop apps, older Caddy 2.6.2 reverse proxies) silently fall back to classical `X25519` on every connection.

---

## Quick Start (Give This to Your Agent)

### Option 1: Install as an Agent Skill

```bash
# Clone into your project's skills directory (works with Claude Code, Codex, Cursor, Antigravity)
git clone https://github.com/0xburn/post-quantum-pqc-audit-skill.git /tmp/pqc-skill
mkdir -p .agents/skills .claude/skills
cp -r /tmp/pqc-skill/skills/pqc-audit .agents/skills/pqc-audit
cp -r /tmp/pqc-skill/skills/pqc-audit .claude/skills/pqc-audit
```

Then ask your agent:
> *"Run the `pqc-audit` skill on this repository and our live production infrastructure, and give me a phased plan for what we control vs. what is vendor-blocked."*

### Option 2: Run the Live TLS Prober Directly

Requires **OpenSSL 3.5+** (on macOS: `brew install openssl`):

```bash
python3 skills/pqc-audit/scripts/probe_tls.py \
  your-app.example.com \
  your-origin.example.com \
  your-bucket.s3.us-west-2.amazonaws.com \
  your-db-pooler.example.com:5432:postgres
```

---

## Plain-English Mental Model

| Category | Threat | Posture | What to Do |
|---|---|---|---|
| **TLS & SSH Key Exchange** (`X25519`, `P-256`) | **Harvest Now, Decrypt Later (HNDL):** Traffic recorded today can be decrypted later by a quantum computer. | **Urgent Today** | Move TLS 1.3 to **`X25519MLKEM768`** (FIPS 203) and SSH to **`mlkem768x25519`** / **`sntrup761x25519`**. |
| **Symmetric Encryption & Hashes** (`AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA256`, `SHA-256/512`, `HKDF`) | Grover's algorithm only halves key strength (256-bit -> 128-bit PQ security). | **Already Quantum-Safe** | **Keep them.** Focus on key separation & rotation hygiene instead. |
| **Digital Signatures** (`RSA`, `ECDSA`, `Ed25519` certs, webhooks, signed URLs) | Requires a live quantum computer *at verification time* to forge (not HNDL). | **Track Vendors** | Don't break third-party webhook verification unilaterally. Adopt **`ML-DSA`** (FIPS 204) as vendors ship it. |

---

## Minimum Runtime Versions for `X25519MLKEM768`

| Stack | Minimum Version | Watch Out For |
|---|---|---|
| **OpenSSL** | `3.5.0+` | Ubuntu 24.04 ships `3.0.13` — system Python & `libpq` are classical-only. |
| **Node.js** | `24.x+` | Node 22.x ships OpenSSL `3.0.x` (no ML-KEM). |
| **Go / Caddy** | `Go 1.24+` / `Caddy 2.10+` | Ubuntu's default apt package installs Caddy `2.6.2` (pre-Go 1.24). |
| **Electron** | `35+` (Chromium 134+) + `net.fetch()` | Main-process Node `fetch()` bypasses Chromium BoringSSL. |
| **OpenSSH** | `9.0+` / `9.9+` | Verify with `ssh -vv` (`sntrup761x25519` or `mlkem768x25519`). |

---

## Anonymized Real-World Case Study: "PulseMetrics"

To show what this skill catches on a real production stack, here is an anonymized audit of **PulseMetrics** — a modern Next.js SaaS app with private file uploads, real-time streaming, a desktop companion app, a mobile app, and an Ubuntu GPU/worker host:

- **Stack:** Next.js on Vercel (Node `22.x`) + Prisma + Managed Serverless Postgres + Managed Auth + AWS S3 + CloudFront + Ubuntu 24.04 worker/GPU server (Caddy `2.6.2`, Python `3.12`) + Electron `27` desktop app + Expo mobile app.

### 4 Real Surprises the Audit Caught

1. **Same database vendor, two different TLS stacks:** The managed Postgres pooler (`ep-quiet-brook-123456-pooler...`) **passed** `X25519MLKEM768` (Rust `rustls` proxy), while the same vendor's Managed Auth host (`ep-quiet-brook-123456.neonauth...`) **failed** (classical `X25519` only).
2. **ORM passed PQC, but Vercel's Node 22 didn't:** Prisma's Rust engine negotiated `X25519MLKEM768`, while **every other outbound Vercel HTTPS call** (S3 SDK, email, webhooks, OAuth APIs) ran on Node 22's OpenSSL 3.0 and silently fell back to classical `X25519`.
3. **Self-hosted Caddy `2.6.2` + EOL Electron `27`:** The team's own live-ingest reverse proxy failed `X25519MLKEM768` solely because Ubuntu 24.04 apt shipped Caddy `2.6.2`. And the Electron desktop app called Node 18's `fetch()` instead of Chromium's `net.fetch()`.
4. **Secret reuse & unencrypted local dump:** Symmetric crypto was already quantum-safe, but one `AUTH_COOKIE_SECRET` was reused across cookies, OAuth state, mobile JWTs, and encrypted DB tokens — and an unencrypted 5 GB `.sql.gz` backup sat in a repo directory.

### What PulseMetrics Fixed Today vs. Left on the Vendor Watchlist

- **Fixed Today (You Control):** Bumped Vercel to Node `24.x`, upgraded Caddy to `2.10+` (Go 1.24+), scheduled Electron `35+` (`net.fetch()`) + macOS notarization and worker OpenSSL 3.5+ upgrades, split shared secrets, added S3 `aws:SecureTransport: false` Deny, and removed the unencrypted local dump.
- **Vendor-Blocked (Re-Probe Quarterly):** Managed Auth TLS, Stripe API TLS, Discord `Ed25519` webhooks, and CloudFront `RSA-2048` signed URLs (5-minute TTL).

---

## Author & License

Built by **[@peteyburn](https://x.com/peteyburn)** (`0xburn`).  
Licensed under the [MIT License](LICENSE).
