# PaymentsStripe

> **Documentation:** [docs.totoglu.com/payments/driver-stripe/](https://docs.totoglu.com/payments/driver-stripe/)

Official Stripe driver module for `Payments`, implementing one-time PaymentIntent charges, manual authorize/capture/void, full and partial refunds, vaulted SetupIntents and PaymentMethods, recurring Subscriptions (with per-seat quantity updates and metered billing via `/v1/billing/meter_events`), Stripe Connect marketplace splits/accounts/transfers, Customer Portal sessions, invoice PDF resolution, transaction status reconciliation, balance transaction fee/net extraction, dispute & external refund webhooks, `DecimalMath` minor-unit scaling, and `Stripe-Signature` HMAC-SHA256 webhook verification.

---

## Requirements

- **PHP:** `>= 8.4`
- **ProcessWire:** `>= 3.0.271`
- **Module Dependencies:** `Payments` (`trk/processwire-payments`)
- **Composer Dependencies:** `trk/processwire-payments: ^1.0`, `trk/processwire-currency: ^1.0`

`PaymentsStripe` creates zero custom SQL tables, zero `Entries` blueprints, and zero frontend JS/CSS bundles; all persistence, routing, and admin UI run through `Payments`.

---

## Installation

```bash
composer require trk/processwire-payments-stripe
php vendor/bin/wire module:install --name=PaymentsStripe
```

Enabling the module declares `'autoload' => false, 'singular' => true, 'paymentsDriver' => true` so `Payments` pulls it on demand when `DriverRegistry` boots, attaching an after-hook on `Payments::registerDrivers` during `init()` to register `StripeGateway` (`driverKey = 'stripe'`).

---

## Quick Start

Configure an active `payments-gateways` entry in `Setup > Payments > Gateways` selecting driver `'stripe'` (e.g., handle `stripe_main`), then route requests through `Payments`:

```php
<?php

declare(strict_types=1);

use ProcessWire\Payments;
use Totoglu\Currency\Value\Money;
use Totoglu\Payments\Domain\PaymentIntentRequest;

$payments = Payments::requireInstance();

$request = new PaymentIntentRequest(
	amount: Money::fromMajor('79.00', 'USD'),
	gatewayHandle: 'stripe_main',
	payableModule: 'Orders',
	payableType: 'order',
	payableId: '501',
	payableReference: 'ORD-501',
	idempotencyKey: 'ord-501-stripe-1',
	returnUrl: 'https://example.com/checkout/return',
	customerEmail: 'customer@example.com',
	customerName: 'Sam Customer'
);

$transaction = $payments->purchase($request);
```

### Vaulting a Card & Charging Recurring Subscriptions

```php
<?php

declare(strict_types=1);

use ProcessWire\Payments;

$payments = Payments::requireInstance();

$subscription = $payments->subscribe([
	'plan_handle' => 'pro-monthly',
	'gateway_handle' => 'stripe_main',
	'user_id' => 42,
	'customer_email' => 'member@example.com',
	'idempotency_key' => 'sub-user-42-pro',
]);

$portalUrl = $payments->customerPortalUrl($subscription->id, 'https://example.com/account');
$invoicePdfUrl = $payments->resolveInvoicePdfUrl($transaction->id, $user);
```

`StripeGateway` also implements:
- **`InvoiceGatewayInterface::fetchInvoice()`:** Resolves fresh Stripe invoice PDF URLs (`GET /v1/invoices/{id}`, `GET /v1/checkout/sessions/{id}?expand[]=invoice&expand[]=payment_intent.latest_charge`, `GET /v1/payment_intents/{id}?expand[]=latest_charge`) and falls back to hosted charge receipts (`receipt_url`) for one-time payments without a Stripe Invoice.
- **`TransactionStatusGatewayInterface::fetchTransactionStatus()`:** Reconciles stale pending/redirect PaymentIntents and Checkout Sessions (`payments:transactions:reconcile`) and extracts balance-transaction `feeMinor` / `netMinor` settlement figures.
- **`QuantitySubscriptionGatewayInterface` & `MeteredSubscriptionGatewayInterface`:** Updates per-seat subscription item quantities (`updateSubscriptionQuantity()`) and reports metered usage to `/v1/billing/meter_events` (`recordUsage()`).
- **`MarketplaceGatewayInterface`:** Maps `PaymentIntentRequest::$platformFeeMinor` / `$splits` to Stripe Connect `transfer_data[destination]`, `application_fee_amount`, or `transfer_group`, onboards connected accounts via `/v1/accounts` (`createSubMerchantAccount()`), and issues payout transfers via `/v1/transfers` (`createMarketplaceTransfer()`).

---

## Configuration (`SchemaForm` Keys)

Configure credentials in `Setup > Payments > Gateways` (or inject via `$env:VAR` / `$config:key` in `Payments` `SecretBox`):

| Setting | Type | Default | Description |
|---|---|---|---|
| `secret_key` | `password` (secret) | `''` | Stripe API secret or restricted key (`rk_...` recommended, or `sk_test_...` / `sk_live_...`). Supports `$env:` / `$config:` references and `'enc:v1:'` encryption. |
| `publishable_key` | `text` | `''` | Client publishable key (`pk_test_...` / `pk_live_...`) for onsite confirmation flows. |
| `webhook_secret` | `password` (secret) | `''` | Endpoint signing secret (`whsec_...`; supports rotated comma-separated or list values) used by `StripeSignatureVerifier`. |
| `capture_method` | `select` | `'automatic'` | Default capture preference (`'automatic'` or `'manual'`; `purchase()` always captures automatically and `authorize()` holds for manual capture). |
| `webhook_tolerance_seconds` | `integer` | `300` | Maximum allowed timestamp drift (seconds, minimum `1`) when verifying `Stripe-Signature`. |
| `api_base_url` | `url` | `'https://api.stripe.com/v1'` | HTTPS `*.stripe.com` REST base URL (validated without embedded credentials). |

---

## Hooks and Events

`PaymentsStripe` hooks into `Payments::registerDrivers` on `init()` to supply `StripeGateway`:

- All payment, dispute, metered usage, and subscription lifecycle events dispatch through standard `Payments` hooks (`afterAuthorize`, `afterCapture`, `afterPurchase`, `afterRefund`, `afterDisputeOpened`, `afterDisputeResolved`, `afterVoid`, `afterFailure`, `afterSubscribe`, `afterPlanSwitch`, `afterCancel`, `afterInvoicePaid`, `afterPaymentFailed`, `afterUsageRecorded`, `onWebhookEvent`).
- Direct module access: `$modules->get('PaymentsStripe')->gateway()` returns the `StripeGateway` instance.

---

## Security & Webhooks

- **Signature Verification (`StripeSignatureVerifier`):** Validates the `Stripe-Signature` header (`t=...,v1=...`) using HMAC-SHA256 over `"{t}.{rawBody}"`, supports multiple `v1=` signatures for zero-downtime key rotation, enforces configurable replay tolerance (`webhook_tolerance_seconds`), and compares digests via `hash_equals`.
- **SSRF Protection (`WireHttpTransport`):** Outbound calls via `StripeHttpClient` run exclusively through `Payments::http()` (`HttpTransportInterface`), enforcing HTTPS, DNS pinning, disabled redirects, and private/CGNAT CIDR blocks.
- **Idempotency:** Every `POST` request sends an `Idempotency-Key` header derived from the `Payments` request/transaction key.
- **Webhook Endpoint:** Configure your Stripe webhook destination to `php vendor/bin/wire payments:webhook:url stripe_main` (`/_payments/webhook/{gatewayHandle}`).

---

## Architecture and Reference

- [API Reference](API.md) — Public module methods, `StripeGateway` capabilities, `StripeHttpClient`, and `StripeSignatureVerifier`.
- [Architecture Guide](docs/ARCHITECTURE.md) — Layering boundaries, `Currency` scaling, request/webhook flow, and Mermaid diagrams.
