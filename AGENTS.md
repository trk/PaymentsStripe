---
description: "Contributor architecture invariants, layering boundaries, security constraints, and verification gates for PaymentsStripe."
---

# PaymentsStripe Contributor Guide

Authoritative development rules for `site/modules/PaymentsStripe` (`ProcessWire\PaymentsStripe`, `Totoglu\PaymentsStripe\*`). See [API.md](API.md) for contracts and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for system boundaries.

---

## 1. Layering & Scope Invariants

- **Strict Driver Scope:** Keep `PaymentsStripe` purely a gateway driver module implementing `Payments` contracts (`PaymentGatewayInterface`, `SavedSourceGatewayInterface`, `SubscriptionGatewayInterface`, `QuantitySubscriptionGatewayInterface`, `MeteredSubscriptionGatewayInterface`, `MarketplaceGatewayInterface`, `WebhookGatewayInterface`, `InvoiceGatewayInterface`, `TransactionStatusGatewayInterface`).
- **Zero Storage or UI Duplication:** Do not introduce custom SQL tables, `Entries` blueprints, Process modules, or JS/CSS assets here; delegate all ledger persistence, encryption, routing, and admin forms to `Payments`.
- **Forbidden Terminology (`LayeringTest.php`):** Keep `.php`, `.md`, `.json`, and `.neon` files completely free of unrelated CMS/framework/icon/PSP terms, unrelated sibling module names, and placeholder markers.
- **Zero Coupling Back Into `Payments`:** Core `Payments` files must never reference `PaymentsStripe` or Stripe classes/handles.

---

## 2. Boot, Transport & Verification Rules

- **Pure Static `PaymentsStripe.info.php` & Pull-Discovery Boot:** Keep `PaymentsStripe.info.php` strictly static (`'autoload' => false, 'singular' => true, 'paymentsDriver' => true`), register `Totoglu\PaymentsStripe` -> `src/` in `__construct()`/`wired()`/`init()`/`gateway()`, and register `StripeGateway` lazily via `Payments::registerDrivers` inside `init()`.
- **Injected SSRF-Safe HTTP Transport:** Route all outbound requests through `StripeHttpClient` over `HttpTransportInterface` (`Payments::http()`); never call raw `curl_*`, `file_get_contents`, or third-party HTTP clients directly.
- **Stripe Minor Units:** Perform every monetary scaling conversion through `StripeGateway::toStripeMinorAmount()` and `fromStripeMinorAmount()` backed by `Currency` `Money`.
- **Constant-Time Webhook Security:** Validate `Stripe-Signature` timestamps and multi-`v1` HMAC-SHA256 signatures via `StripeSignatureVerifier` (injectable clock for deterministic tests) before returning `WebhookEvent`.

---

## 3. i18n & Verification Gates

- Test files under `tests/` must begin with `<?php // __(file-not-translatable)`.
- Run verification sequentially against the shared workspace:

```bash
php vendor/bin/wire version --json
./vendor/bin/phpstan analyse -c site/modules/PaymentsStripe/phpstan.neon --no-progress --memory-limit=1G
./vendor/bin/pest site/modules/PaymentsStripe/tests
php vendor/bin/wire boost:validate --module=PaymentsStripe --strict --json
```
