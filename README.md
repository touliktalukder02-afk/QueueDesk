# QueueDesk 1.3 — Cloudflare Workers + D1

This build is an **adaptation of QueueDesk 1.2.2** for Cloudflare Workers (free tier) and Cloudflare D1 (persistent SQLite-compatible SQL). It does **not** reuse Warranted's database. No previous local queues are imported automatically.

## Included
- Responsive mobile and desktop UI, with organizer / visitor separation.
- Worker API and durable D1 database for queues, walk-ins, visitor tickets, contact information, password recovery and organizer sessions.
- Server-side, **database-backed** rate limits: 5 queues/hour/IP, 12 joins/minute/IP/queue, 8 login/recovery attempts/minute/IP/queue, and 100 POSTs/minute/IP.
- Password and recovery code hashing using salted PBKDF2-SHA256 (210,000 iterations); no plaintext stored. Session tokens hashed with SHA-256 and expire after 30 minutes.
- Automatic daily pruning of expired session and limiter rows.
- Public queue reads expose only non-sensitive queue statistics and the ticket identified by its opaque token; organizer credentials required for roster and contacts.

## One-time setup (requires your own Cloudflare account)

1. Install Node.js 22 or newer. Open Terminal/CMD in this `QueueDesk` directory.
2. `npm install`
3. `npx wrangler login` (browser opens; sign in to **your** Cloudflare account).
4. `npx wrangler deploy` — Wrangler's resource auto-provisioning should create `queuedesk-d1` for the `DB` binding. If prompted, approve only the **free** D1 resource. The initial deployment will have no schema; do not use the app yet.
5. `npx wrangler d1 migrations apply queuedesk-d1 --remote` — this initializes the production schema. Confirm the migration.
6. `npx wrangler deploy` again. Open the `*.workers.dev` URL Wrangler prints, test on phone and computer.

If your Wrangler version asks for `database_id` instead of auto-provisioning, run `npx wrangler d1 create queuedesk-d1`, copy the returned ID into `d1_databases[0].database_id` in `wrangler.jsonc`, then run migrations and deploy.

**Do not** run migrations against an existing Supabase database, or copy a `.env` containing personal keys into the repository. D1 is created within your Cloudflare account.

## Local tests

- `node test_worker.mjs` — tests SQL calls using an in-memory local D1 API shim with SQLite. This is a compatibility test, not a real Cloudflare deployment test.
- `npm run test:syntax` — worker syntax validation.
- `npm run db:local` followed by `npm run dev` — runs with locally emulated D1 (requires Wrangler dependencies).

## Final live acceptance checks

1. Open the same queue from two independent devices; join both and reload both.
2. Organizer logs in, adds a walk-in, reorders, serves, skips, restores, and signs out.
3. A new private window without organizer credentials must never see roster, phones, emails, or management controls.
4. Test invalid passwords and repeated joins to confirm 429 rate limiting.
5. View on 375px mobile width to check no sideways scrolling and readable button labels.
6. Check Cloudflare analytics and D1 usage remain within free allowance.

## Security / limits

- Suitable for a limited **demo/pilot**, not a compliance-certified hospital or public-sector installation. Do not enter actual sensitive patient details in demos.
- Recovery is via a private code issued at queue creation, **not** email.
- Public QR links contain queue identity, not organizer credentials.
- On Workers Free plan, CPU and D1 query allowances are limited. Slow password-derived operations or heavier concurrent load need runtime validation; no guarantee of scale is implied.
- This cloud deployment creates **new** queues; it does not import the original `queue.sqlite`. Maintain it separately.
