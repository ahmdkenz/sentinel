# qaify/sentinel

A security sensor **and shield** for Laravel apps. It blocks common attacks before they reach your controllers, and sends activity to the **SOC Qaify** (the attack globe, Sentinel incidents, IP blocks, and Telegram/email notifications).

It records, without slowing requests down (all work happens in `terminate()` after the response is sent):

| Type | Example | Default severity |
| --- | --- | --- |
| `auth_failed` | 401/403/429 on the login endpoint | low / medium (locked) |
| `payload` | SQLi, XSS, traversal, LFI, RCE, SSTI, log4shell in the path/query | medium; **high** if answered with 2xx |
| `probe_path` | `/.env`, `/.git`, `wp-admin`, `phpmyadmin`, backup files | low; **high** if the file is actually served |
| `scanner` | user-agent sqlmap, nikto, nuclei, … | medium |
| `admin_new_ip` | an admin performs a POST/PUT/PATCH/DELETE from an IP not seen in 30 days | medium |
| `server_error`, `unauthorized`, `forbidden`, `rate_limited` | 5xx / 401 / 403 / 429 outside login | low |
| `blocked` | a request from an IP the Shield is blocking (0.2.0+) | low |

Since 0.2.0 each event also carries `action`: `blocked` (rejected by the Shield) or `flagged` (would have been blocked; observe mode).

Qaify then decides on incidents: brute force, credential stuffing, a payload that got through, a 5xx spike, a 401/403/429 spike, and so on.

## Shield (0.2.0+)

Since 0.2.0 the sensor also **blocks** attacks in `handle()`, before the request reaches your controllers. Anything that goes wrong inside the shield lets the request through (fail-open).

| Rule | Response |
| --- | --- |
| SQLi (UNION, stacked, time-based), shell commands, Log4Shell, system file reads, path traversal, PHP wrappers | 403 |
| XSS, boolean SQLi, SSTI (more prone to false positives) | 403 only in **strict** mode |
| `/.env`, `/.git`, `.aws/credentials`, web shells, `vendor/phpunit` | 404 (looks like a missing file) |
| Scanner user agents (sqlmap, nikto, nuclei, …) | 403 |
| 20 failed logins per IP or 10 per account in 10 minutes | 429 with `Retry-After` |
| An IP that gets blocked again and again (5× in 10 min) | local penalty: login & writes blocked for 30 min, everything after 20× |
| An IP blocked by Qaify | `write` level: login & POST/PUT/PATCH/DELETE blocked, reads still allowed; `full` level: everything blocked |

Qaify sends its IP blocks and policy back in the response to each batch or heartbeat. A block reaches the app within 1 minute, or within 5 minutes when the app is quiet. Blocks use the same `ip_hash`, so raw IPs still never leave the server. The 403 body contains a 12-character `ref`. A legitimate user who got blocked can pass it to an admin, who finds and lifts the block in **SOC → app → Shield**.

The shield never blocks these **by IP**: addresses in `QAIFY_SENTINEL_ALLOW`, private/loopback IPs, and Cloudflare ranges. If `TrustProxies` is misconfigured, every visitor looks like a Cloudflare IP, and blocking that IP would lock everyone out. Malicious payloads from those IPs are still rejected per request. The sensor reports when it sees proxy IPs, and Qaify shows a TrustProxies warning.

```dotenv
QAIFY_SENTINEL_MODE=block          # block | observe (log "would block" only) | off
QAIFY_SENTINEL_ALLOW=203.0.113.0/24,198.51.100.7
QAIFY_SENTINEL_STRICT=false
```

The effective mode is the more lenient of `.env` and the policy set in Qaify. Use `QAIFY_SENTINEL_MODE=observe` as a kill switch if real users get blocked. Shield state lives in `{buffer_path}/shield/`: 256 small block shards, so each request reads one tiny file and needs no database or cache.

## Privacy

- No request body, query values, headers, cookies, or **raw IPs** ever leave the server.
- The IP is sent as `ip_hash` (an HMAC with `APP_KEY`) plus `ip_prefix` (the /24 or /48 network address), which Qaify only uses for geolocation and then **discards**.
- The login username is sent only as `subject_hash` (an HMAC). Payload detection sends only the rule id (e.g. `sqli.union`), never the text that matched.

## Installation

1. Create a token in Qaify: **SOC → app → Domain & Sensor tab → Create Sentinel token**.
2. Install the package and fill in `.env`:

   ```bash
   composer require qaify/sentinel
   ```

   ```dotenv
   QAIFY_SENTINEL_URL=https://api.qaify.example
   QAIFY_SENTINEL_TOKEN=qsn_…
   ```

3. Run `php artisan config:cache` (if config is cached), then `php artisan sentinel:test` to check the connection.
4. The scheduler must be running (`* * * * * php artisan schedule:run`). `sentinel:flush` is scheduled automatically every minute.

The middleware is registered globally on its own. Nothing needs to be added to `bootstrap/app.php`.

## Configuration (optional)

To publish the config: `php artisan vendor:publish --tag=sentinel-config`.

- `login_paths`: login endpoint patterns (default `api/*/auth/login`, `api/auth/login`, `login`).
- `login_fields`: the username field that gets hashed (`username`, `email`).
- `admin_check`: a callable or `"Class@method"`. Default: `$user->hasRole(['ADMIN'])` (spatie/laravel-permission).
- `ignore_paths`: paths that are never recorded (`up`, `health`, …).
- `status_events`: `false` sends only traffic counters for 401/403/429/5xx outside login.
- `buffer_path`: the per-minute buffer folder (default `storage/framework/sentinel`, capped at 1 MB per minute, purged after 24 hours).

## How it works

1. Each request appends one line to `storage/framework/sentinel/{YmdHi}.jsonl` (`flock`, ±100 bytes).
2. `sentinel:flush` sends each closed minute as one batch to `POST {url}/api/sentinel/batch`. Identical events are merged (`count`).
3. The `batch_id` is deterministic, so resends are safe: Qaify ignores duplicates.
4. On 2xx the file is deleted. On a network error or 5xx it is retried the next minute. On 401 it stops; check the token.
5. When the app is quiet (no requests, so no minute files) and nothing was sent for 5 minutes, `sentinel:flush` sends an empty heartbeat batch. Without it, Qaify would report "Sensor Sentinel stopped sending data" every night. The last successful send is stored as the mtime of `{buffer_path}/.heartbeat`. Heartbeats need version 0.1.2 or later: the `v0.1.1` tag points at the 0.1.0 code, so it has no heartbeat.

Qaify's own scans (user-agent `QaifyScanner` / `QaifyMonitor`) are tagged `agent=qaify`. A user-agent is easy to copy, so Qaify also checks where the request came from.

From 0.2.0, every ZAP/nuclei request in a Qaify scan carries an `X-Qaify-Scan` header holding a per-scan token. The sensor sends only its sha256 (`scan_tag`), never the token itself. Qaify accepts the request as its own scan when the tag matches a scan of the same app that was running at that time. This works behind proxies and CDNs (for example a FE on Vercel forwarding `/api` to this BE), where the source IP is not the GitHub runner. Older sensors fall back to the network check and may label scans that went through a proxy as "menyamar sebagai Qaify".

Contract: `contracts/sentinel-batch.schema.json` in the Qaify repo.

## Development

```bash
composer install
composer test
```

## Release

This folder is its own git repository (`main`), published to the public `qaify-sentinel` GitHub repo. To release: commit, add a tag `v0.x.y`, and run `git push origin main --tags`. Packagist picks up the tag through its GitHub webhook.

If an app commits its `vendor/` directory (for example a shared-hosting deploy), run `composer require` locally and commit `vendor/`. Don't run it on the server.
