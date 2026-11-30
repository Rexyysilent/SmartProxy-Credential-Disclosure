# SmartProxy (<= 2.4.2) — Cross-Proxy Basic Authentication Credential Disclosure (`ProxyAuthentication.ts`)

> Private security-disclosure workspace.

- **Discoverer:** Souparna Majumder
- **Vendor / Maintainer:** `salarcode` (Salar Khalilzadeh)
- **Affected Product:** SmartProxy Browser Extension (Firefox & Chrome)
- **Affected Versions:** `<= 2.4.2` (Source tag `v2.4.2`, commit `3480735a`; signed Firefox `2.4.2` XPI SHA-256: `9DA2D936A0445084B5DEB1CF272221235FB3CA6CCB544EFA26D877CFC6D0191C`)
- **CWE:** `CWE-200` (Exposure of Sensitive Information to an Unauthorized Actor), `CWE-441` (Unintended Proxy or Intermediary)
- **CVSS v3.1:** `6.1 (Medium)` — AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N
- **Source Repository:** https://github.com/salarcode/SmartProxy

## Summary

SmartProxy (<= 2.4.2, ~100,000 combined active users across Firefox and Chrome) allows users to configure multiple proxy servers (for example, a primary authenticated proxy server `Proxy A` alongside a secondary or rule-selected proxy server `Proxy B`).

In `src/core/ProxyAuthentication.ts`, the extension registers a blocking `webRequest.onAuthRequired` listener across `['*://*/*', 'ws://*/*', 'wss://*/*', 'ftp://*/*']` (`ProxyAuthentication.ts:37-40`, `definitions.ts:30`). Although the handler checks `if (!requestDetails.isProxy) return {};` (`ProxyAuthentication.ts:128`), it fails to verify that `requestDetails.challenger.host` and `requestDetails.challenger.port` match the proxy server whose credentials are being returned. As a result, a secondary or rule-selected proxy server that issues an `HTTP 407 Proxy Authentication Required` Basic challenge receives the user's primary/default proxy server credentials (`username` and `password`).

## Root Cause

1. **Firefox Handler (`src/core/ProxyAuthentication.ts:128-183` & `src/core/ProxyEngineFirefox.ts:305-308`):**

   - `ProxyEngineFirefox.ts:305` only records an entry in the `specialRequests` map when `matchedRule.proxy.username` is truthy (`setSpecialUrl("${matchedRule.proxy.host}:${matchedRule.proxy.port}", null, matchedRule.proxy)` at `:308`).
   - When a rule routes a domain through a secondary proxy server configured without a username, no entry exists in `specialRequests`. If that secondary proxy responds with `HTTP 407 Proxy Authentication Required`, the fallback at `ProxyAuthentication.ts:181-183` returns `currentProxy` (the user's primary/default proxy credentials from `Settings.ts:618-628`) without comparing `requestDetails.challenger.host:port` against `currentProxy.host:port`.
   - Even when the rule-selected proxy has its own username, `retrieveSpecialUrlMode(serverHost, true)` (`ProxyEngineSpecialRequests.ts:32-44`) deletes the `host:port`-keyed map entry on its first read. When two concurrent requests traverse the rule-selected proxy and receive `407`, the first request deletes the entry and the second falls through to lines `181-183`, sending `currentProxy`'s credentials to the rule-selected proxy.

2. **Chrome Handler (`onAuthRequiredChromeAsync`, `src/core/ProxyAuthentication.ts:53-125`):**

   - `onAuthRequiredChromeAsync` (which contains `// TODO: find a way to proxy authentication for proxy selected in the rule` at line `79`) never consults the rule-selected proxy map and unconditionally returns `currentProxyServer`'s credentials to whichever proxy server issued the `407` challenge.

## Steps to Reproduce

1. Install SmartProxy `2.4.2` and configure an authenticated primary/default proxy server (`Proxy A`) with private Basic credentials.
2. Add a routing rule directing a target domain through a secondary/unauthenticated proxy server (`Proxy B`).
3. Visit a URL matching the rule for `Proxy B`, where `Proxy B` responds with `HTTP/1.1 407 Proxy Authentication Required` and `WWW-Authenticate: Basic`.
4. **Observed Behavior:** In both Chrome (unconditionally at `ProxyAuthentication.ts:53-125`) and Firefox (via the fallback at `ProxyAuthentication.ts:181-183`), SmartProxy supplies `Proxy A`'s `username` and `password` in `Proxy-Authorization: Basic ...` to `Proxy B` without verifying `requestDetails.challenger.host:port`.

## Recommended Fix

1. Before returning `currentProxy` / `currentProxyServer` credentials in `ProxyAuthentication.ts`, verify that `requestDetails.challenger.host` and `requestDetails.challenger.port` match `currentProxy.host` and `currentProxy.port`.
2. Key `specialRequests` entries by `requestDetails.requestId` (rather than deleting a shared `host:port` entry on first read in `retrieveSpecialUrlMode`).

## Disclosure Timeline

- **2026-11-11:** Attempted private disclosure to the maintainer's contact address listed in `manifest.json` (`smartproxy@salarcode.com`). The vendor's mail server rejected delivery with SMTP `503 This mail server requires authentication when attempting to send to a non-local e-mail address`. GitHub Private Vulnerability Reporting is disabled on https://github.com/salarcode/SmartProxy.
- **2026-11-30:** Upstream repository confirmed unmaintained with no active private security channel; public advisory published and CVE ID requested via MITRE CNA-LR.
