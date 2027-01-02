# SiteGuard 24/7 watch — how it works, free-tier limits

SiteGuard watches a website's **uptime, SSL certificate expiry and
domain registration expiry**, and produces a ready-to-send alert text
(✅/⚠️/🚨 with the exact problem and what to do).

## Two ways to run it

1. **In the app (Monitor page):** one-click check, runs in the
   background so the GUI never freezes.
2. **Cloud watch (PC off):** the backend
   (`zohaib-anwar-backend`) exposes:
   - `POST /api/siteguard/check` — instant check
   - `POST /api/siteguard/register` — register a site + interval
     (default every 6 hours, minimum 1 hour) + alert target
   - `GET /api/siteguard/sites` — registered sites and last verdict
   - `POST /api/siteguard/run-due` — scheduler entry point; an external
     cron pings it, it checks every due site and returns alert texts
     for warning/critical results (protect with the
     `SITEGUARD_CRON_TOKEN` env var + `X-Cron-Token` header)
   - All URLs pass SSRF validation (public http/https only).

## Free-tier limits (honest, no subscription to start)

- Checks are **periodic, not real-time** (hourly at best on free tier).
- The free backend may **sleep/wake**, so a scheduled check can run late.
- Registry is **in-process**: a backend redeploy clears registrations —
  re-register after deploys. (Persistent storage is a later upgrade.)
- Caps: **25 sites**, max 25 checks per scheduler run, rate-limited API.
- Alert delivery uses the owner's own channel (Telegram/email) — the API
  returns the alert text; it never spams anyone by itself.

These limits are also returned in every API response (`free_tier`), so
the UI can show them instead of over-promising "real-time 24/7".
