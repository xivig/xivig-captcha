# 08. Publishing to Packagist (Step-by-Step Guide)

This guide documents how **`xivig/captcha`** is published and maintained on [Packagist.org](https://packagist.org/packages/xivig/captcha), enabling developers to install it via `composer require xivig/captcha`.

---

## 1. Prerequisites Checklist

Before publishing a release, ensure the following are in place:
- [x] Valid `composer.json` with `"name": "xivig/captcha"` (passes `composer validate --strict`).
- [x] Standard `LICENSE` file (MIT).
- [x] Configured `.gitignore` (excludes `vendor/`, `composer.lock`, storage files).
- [x] All 22 automated security tests passing (`php tests/run_tests.php`) and JS syntax checks passing (`node --check`).

---

## 2. Step 1: Initialize Git Repository & Commit

Open a terminal in the package directory (`E:\0.2027-project\0\xivig-captcha`):

```bash
cd "E:\0.2027-project\0\xivig-captcha"

# Initialize local git repository
git init -b main

# Stage all files
git add .

# Create initial commit
git commit -m "feat: release Xivig Captcha v2.0.0 enterprise anti-abuse engine"

# Create semantic version tag
git tag -a v2.1.0 -m "Release v2.1.0"
```

---

## 3. Step 2: Public GitHub Repository

Packagist indexes the public GitHub repository at [github.com/xivig/xivig-captcha](https://github.com/xivig/xivig-captcha):

```bash
# Push code and release tags
git push -u origin main --follow-tags
```

---

## 4. Step 3: Packagist Listing & Automatic Updates

`xivig/captcha` is published on Packagist at [`https://packagist.org/packages/xivig/captcha`](https://packagist.org/packages/xivig/captcha).

---

## 6. Step 5: Configure Automatic Updates (GitHub Webhook)

To ensure Packagist automatically updates whenever you push a new release tag:

### Option A: Automatic via GitHub OAuth (Recommended)
1. On Packagist, go to **Profile > Settings**.
2. Under **GitHub Integration**, connect your GitHub account.
3. Packagist will automatically configure push webhooks for your repositories.

### Option B: Manual Webhook Setup
1. In Packagist, copy your **API Token** from **Profile > Show API Token**.
2. In your GitHub repository, navigate to **Settings > Webhooks > Add webhook**.
3. Fill in the webhook form:
   - **Payload URL**: `https://packagist.org/api/github?username=<YOUR_PACKAGIST_USERNAME>`
   - **Content type**: `application/json`
   - **Secret**: Paste your Packagist API Token.
   - **Which events**: Select *"Just the push event"*.
   - **Active**: Checked.
4. Click **Add webhook**.

---

## 7. Step 6: Verifying Installation

Any PHP developer can now install your package globally in their projects:

```bash
composer require xivig/captcha
```

Or target the `2.x` release line:
```bash
composer require xivig/captcha:^2.1
```
