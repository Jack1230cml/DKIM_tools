# Public deployment security review — 2026-10-16

Scope: repository code, Node.js production dependencies, public subject-check API and test coverage. The user provided https://dkim.readyspace.com.hk/ for deployment checks. HTTPS requests (homepage/health and HEAD-only sensitive-path probes) were blocked by this cloud environment's egress proxy with CONNECT 403; no website response or actual Plesk/mailbox configuration was obtained. The hostname was added to the cloud configuration draft, preserving the existing allowlist, but the draft has not been applied or published. This is a focused code review and hardening change, not a complete penetration test.

## Findings and changes

| Finding before this change | Risk | Resolution |
| --- | --- | --- |
| Anonymous challenge creation and polling opened unlimited IMAP connections and repeated verification work | High: mailbox connection exhaustion, CPU/memory exhaustion | Per-IP limits, two active operations per Node.js process, bounded challenge cache, coalescing of concurrent requests, 10-second polling cooldown, completed-result cache |
| Upload UI was removed but `/api/verify` still accepted arbitrary 10 MiB EML/MSG uploads | Medium: unnecessary parser and upload attack surface | Endpoint removed; MSG parser, multer and their unused dependencies removed |
| Legacy mailbox listing and arbitrary UID verification endpoints remained reachable with the old admin token | Medium: unnecessary access to the whole mailbox | Both endpoints removed; they return 404 even with an old token |
| DNS timeout did not limit synchronous mail parsing or all IMAP activity | High: crafted mail or slow IMAP operations could hold service resources | IMAP operation deadline 30 seconds; verification in a worker with 25-second deadline, 128 MiB V8 old-generation / 16 MiB young-generation limits; worker terminated afterwards |
| Only message size and signature count were capped | Medium: large header/key parsing cost | 10 MiB message, 64 KiB header, ten DKIM signatures, maximum 16 KiB aggregate TXT response and ten TXT records |
| Formerly shared UI/admin access code was reused for challenge signing | Medium: someone who knew that code could forge challenge scope | Old `accessToken` ignored; separate private generated key or explicit `challengeSecret` required |
| Missing browser isolation headers and broad error handling | Medium/low | CSP, frame denial, no-referrer, nosniff, no-store, permissions restrictions, same-site JSON-only POSTs, body size and compressed request rejection, sanitized parsing/internal errors |
| UI implied mail was never stored anywhere | Privacy accuracy | Clarified: application does not persist message content; received messages remain in the Plesk mailbox until cleaned up |

No confirmed authentication bypass, arbitrary mailbox reading, rendered-mail XSS or IMAP TLS verification bypass was found in the reviewed challenge path. Challenge subjects use 128 bits of randomness. Tokens are HMAC-signed, expire after 15 minutes, bind to the selected mailbox and include the starting UID and UIDVALIDITY. Candidates are checked for exact subject equality before download. React renders untrusted result text without HTML injection. IMAP is opened read-only with certificate validation. These properties are covered by targeted tests; they do not prove the whole deployed system is secure.

The DNS resolver performs TXT queries for DKIM names, not HTTP fetches to sender-supplied URLs. It uses the server's configured DNS resolver; no DNSSEC validation is claimed. DKIM PASS does not establish sender trust, SPF or DMARC alignment.

## Default resource controls

- 10 challenge creations per IP per 15 minutes.
- 120 check requests per IP per minute; IPv6 addresses are grouped by the rate limiter's default /56 subnet.
- Two active IMAP/verification operations per process; excess requests receive 503.
- Same challenge: one in-flight operation, minimum 10 seconds between mailbox searches, completed response cached until expiry.
- At most 500 cached challenges per process; no message body is cached.
- IMAP transaction deadline 30 seconds; DNS requests five seconds each / 20-second shared budget; verifier worker deadline 25 seconds. Finding and verifying a message can take up to approximately 55 seconds in total.

Limits and caches are **per process** and reset at restart. They are not a distributed DDoS defense. Plesk's worker count multiplies concurrency and memory use; each verification also allocates buffers outside V8's managed heap. Start with a small worker count, monitor actual RSS and IMAP login failures, and enforce site-wide request/connection limits at Nginx, the hosting provider or an edge service. At higher traffic use a shared store/queue rather than merely increasing workers. No CAPTCHA integration is included. A Node.js worker is a CPU/memory isolation boundary, not an OS security sandbox; it retains the application account's permissions.

## Plesk launch requirements (not verified by repository tests)

1. Use a **dedicated test mailbox**, never a personal/company inbox. Receiving address is public. Give it a quota, a maximum message size around 10 MiB, normal SMTP spam/connection controls and a published retention period. Configure cleanup in Plesk/mail administration; the app deliberately does not delete mail. Do not enable an unrestricted auto-reply or forwarding rule.
2. Document Root must be `ApplicationRoot/dist`. Keep the repository, `.git`, configuration, private key, backups and logs outside the public tree. Prefer `MAILBOX_CONFIG` pointing to a private directory outside all document roots. Set mailbox JSON and key permissions to 600, owned by the app account. Restrict subscription/backup access as they contain credentials.
3. Force HTTPS with a valid certificate; use current Node.js 24 LTS and a patched Plesk/OS/mail service. Set `NODE_ENV=production` and `PUBLIC_ORIGIN=https://your-domain.example` in Plesk custom environment variables.
4. Leave `TRUSTED_PROXIES` unset unless the forwarding path is understood. Default behavior ignores spoofed X-Forwarded-For. If Nginx/Apache masks every client behind loopback, limits are shared by those clients; configure only the actual trusted proxy IPs/CIDRs (for example `127.0.0.1/32,::1/128`) after ensuring the proxy overwrites/safely constructs forwarding headers and direct backend access is blocked. Never trust every proxy or arbitrary incoming forwarded IPs.
5. Plesk may serve the built HTML/assets directly through Nginx, bypassing Express. Apply the same security headers at the web server as described in README, verify them on the **actual page**, and deny dotfiles/private paths there. Ensure CDN/WAF access logs do not capture API bodies or challenge tokens.
6. Configure edge rate limits, connection limits and request body cap (the API needs only 4 KiB JSON; 16 KiB at the proxy allows overhead). Do not expose a development/Vite server or backend port to the Internet. Set a backend response timeout around 60 seconds to allow bounded IMAP plus verification work; configure a short request-body read timeout against slow uploads.
7. Run `npm ci --include=dev`, `npm run build`, `npm test`, `npm audit --omit=dev`, then restart the app. After a successful build, production can prune dev dependencies with `npm prune --omit=dev`; reinstall dev dependencies for the next build. Avoid npm `--force` audit fixes and never disable TLS/signature checks.
8. Verify `/api/health` reports `apiVersion: 3`; removed endpoints must return 404; sensitive file URLs must not return contents. Send a real test email and confirm PASS plus a tampered-mail failure in a controlled test. Audit HTTP errors, CPU/RSS, disk quota and dependency advisories over time without recording mail content/passwords/tokens.

## Evidence and limits

The production build and 26 tests passed. Dependency audit (`npm audit --omit=dev`) completed with no reported advisories at review time; this is a point-in-time registry result, not proof that dependencies contain no vulnerabilities. Tests exercise actual RSA signing/verification, altered bodies/wrong keys, signed challenge tampering/expiry, exact subject/UID binding, removed APIs, anonymous flow without secret disclosure, read-only IMAP contracts, size limits, timeouts, worker termination, request coalescing, rate limits and forwarded-IP spoofing. IMAP protocol interaction in those tests uses an injected client; real server permissions, DNS reachability, HTTPS and proxy behavior require deployment validation.
