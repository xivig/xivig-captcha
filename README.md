# Xivig CAPTCHA — Aegis PHP Anti-Abuse Toolkit

[![Latest Stable Version](https://img.shields.io/packagist/v/xivig/captcha.svg?style=flat-square)](https://packagist.org/packages/xivig/captcha)
[![Total Downloads](https://img.shields.io/packagist/dt/xivig/captcha.svg?style=flat-square)](https://packagist.org/packages/xivig/captcha)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![PHP Version](https://img.shields.io/badge/php-%3E%3D8.2-8892BF.svg?style=flat-square)](https://php.net)
[![Build Status](https://img.shields.io/github/actions/workflow/status/xivig/xivig-captcha/ci.yml?branch=main&style=flat-square)](https://github.com/xivig/xivig-captcha/actions)

**Packagist:** [`xivig/captcha`](https://packagist.org/packages/xivig/captcha) · **GitHub:** [`xivig/xivig-captcha`](https://github.com/xivig/xivig-captcha)

`xivig/captcha` is a privacy-conscious, framework-agnostic PHP challenge and anti-abuse toolkit. It combines bounded SHA-256 Proof-of-Work, server-rendered Image CAPTCHAs, interactive slider puzzles, and acoustic WAV challenges, with integrations for Laravel, WordPress, PSR-15, and Native PHP.

> **Security boundary:** Passing a PoW or CAPTCHA challenge demonstrates bounded computational or user effort, not absolute proof of human identity. Always pair Aegis with server-side per-account rate limiting, CSRF protection, `TrustProxies` configuration, input validation, and abuse monitoring.

## What it provides

- **AES-256-GCM Challenge Tokens (`TokenEngine` & `SealedToken`)**: HKDF-SHA256 derived keys, versioned AAD, TTL/clock-skew checks, `/24` IPv4 and `/64` IPv6 subnet binding, SHA-256 User-Agent binding, and single-use nonce consumption.
- **Visual Image CAPTCHA (`mode: 'image'`)**: Server-rendered distorted-text PNG (GD) with SVG fallback, encrypted `image_token` bound to the parent challenge seed (blocking cross-IP/session solver-farm transplanting), full-width responsive UI, and refresh support.
- **Interactive Slider Puzzle (`mode: 'interactive'`)**: Server-rendered cutout puzzle (GD/SVG) with encrypted coordinates (`SealedToken`), parent-challenge binding, mandatory step-up enforcement, and keyboard/touch drag support.
- **Accessible Audio Challenge (`AudioChallenge`)**: Synthesized multi-harmonic WAV stream with frequency/timing jitter and shaped pink noise, sealed in AES-256-GCM without plaintext leaks.
- **Bounded Proof-of-Work (`mode: 'invisible'` / `'hybrid'`)**: Web Worker solver (`aegis-worker.js`) for strict CSP environments with a yielding main-thread fallback.
- **Hardened Rate Limiting & IP Filtering**: Sliding-window `RateLimiter` with Redis Lua script + multi-process `flock(LOCK_EX)` file fallback, IPv6 `/64` subnet masking, expired-file GC, CIDR `ip_whitelist`, and optional `block_datacenter_ips` + `datacenter_cidrs`.
- **Adaptive Difficulty**: Multi-process file-backed burst detection (`AdaptiveDifficulty`) that scales difficulty under subnet traffic spikes.
- **Atomic Replay Protection**: Native `RedisNonceStorage` (`SET NX EX`), `Psr16NonceStorage` (strict atomic `add()`), and `FileNonceStorage` (`flock(LOCK_EX)`).
- **Framework Integrations**: Laravel 10–13 (auto-discovered ServiceProvider, Blade directives, `AegisHumanRule`, `AegisProtectMiddleware`, fallback asset routes, Redis rate limiter wiring), PSR-15/PSR-17 middleware, Native PHP helper, and WordPress/WooCommerce plugin.

## Requirements

- PHP 8.2+ with `ext-openssl`, `ext-json`, and `ext-hash`.
- Optional: `ext-gd` for PNG rendering in `ImageChallenge` and `InteractiveChallenge` (automatic SVG fallback if omitted), and `ext-redis` for distributed Redis storage/rate-limiting.
- Browser with Fetch, Web Crypto, and modern JavaScript.

## Installation

Install from [Packagist](https://packagist.org/packages/xivig/captcha):

```bash
composer require xivig/captcha
```

Generate a dedicated secret (do not commit it):

```bash
php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"
```

Set `AEGIS_SECRET_KEY` in the environment (or `AEGIS_MODE=image` for visual image CAPTCHA). In Laravel, publish config and assets:

```bash
php artisan vendor:publish --tag=aegis-config
php artisan vendor:publish --tag=aegis-assets
```

## Image CAPTCHA & Laravel usage

Enable image CAPTCHA in `.env`:

```env
AEGIS_MODE=image
AEGIS_POW_DIFFICULTY=3
```

Validate in your controller:

```php
use Aegis\Captcha\Adapters\Laravel\Rules\AegisHumanRule;

$request->validate([
    'aegis_payload' => ['required', new AegisHumanRule()],
]);
```

Place the widget inside your Blade form:

```blade
@aegisStyle
<form method="POST" action="/submit">
    @csrf
    @aegisWidget
    @error('aegis_payload')
        <div class="invalid-feedback d-block">{{ $message }}</div>
    @enderror
    <button type="submit">Submit</button>
</form>
@aegisScript
<script>
    document.addEventListener('DOMContentLoaded', () => new Aegis());
</script>
```

The Laravel service provider registers the challenge route. Keep the framework CSRF middleware enabled on the form route.

## Native PHP usage

```php
use Aegis\Captcha\Adapters\Native\NativeAegis;

NativeAegis::setup($_ENV['AEGIS_SECRET_KEY']);
NativeAegis::handleChallengeEndpoint(); // call before output

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $result = NativeAegis::verifyPost();
    if (!$result->isHuman) {
        http_response_code(403);
        exit('Security check failed. Please retry.');
    }
}
```

## Replay storage and scaling

For a single-node deployment, the locked file store can be used. For multiple nodes, configure a shared cache whose `add(key, value, ttl)` operation is atomic (Laravel's cache repository backed by Redis is a suitable pattern). PSR-16 does not itself guarantee atomic add; the adapter refuses unsafe `has()` + `set()` implementations. Do not use node-local file storage behind a load balancer.

## Testing

```bash
php tests/run_tests.php
```

## Documentation

- [Complete Documentation Index](DOCUMENTATION.md)
- [01. Architecture & Getting Started](docs/01-getting-started.md)
- [02. Configuration Reference](docs/02-configuration.md)
- [03. Challenge Modes (PoW, Slider, Audio)](docs/03-challenge-modes.md)
- [04. Framework Integrations (Laravel, Symfony, WordPress, PSR-15, CI4, Yii, Native)](docs/04-framework-integrations/)
- [05. Frontend SDK & SPAs (React, Vue, Svelte)](docs/05-frontend-and-spas.md)
- [06. Security & Storage Architecture](docs/06-security-and-storage.md)
- [07. Production Deployment (cPanel, VPS, K8s, Cloudflare)](docs/07-production-deployment.md)
