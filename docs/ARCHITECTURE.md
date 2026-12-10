# PaymentsStripe Architecture

## Overview & Layering Boundaries

`PaymentsStripe` is an isolated gateway driver module layered directly above `Payments` (and `Currency` `Money` / `DecimalMath`).

- **Pure Driver Isolation:** Contains zero SQL tables, zero `Entries` blueprints, zero ProcessWire routes, and zero frontend assets. All ledger state, idempotency locks, encrypted credentials, and AppShell UI reside in `Payments`.
- **Single-Way Coupling:** Depends only on `Payments` contracts and DTOs (`PaymentGatewayInterface`, `SavedSourceGatewayInterface`, `SubscriptionGatewayInterface`, `QuantitySubscriptionGatewayInterface`, `MeteredSubscriptionGatewayInterface`, `MarketplaceGatewayInterface`, `WebhookGatewayInterface`, `InvoiceGatewayInterface`, `TransactionStatusGatewayInterface`, and `HttpTransportInterface`). `Payments` knows nothing about `PaymentsStripe` or Stripe internals.
- **No Sibling Cross-References:** Never imports or references unrelated domain modules or other payment drivers.

```mermaid
flowchart LR
	WP["Payments (Ledger & Subscription Orchestrator)"] -->|"Payments::registerDrivers"| Mod["ProcessWire\PaymentsStripe"]
	Mod --> GW["StripeGateway (Driver & Money Scaling)"]
	GW --> HC["StripeHttpClient (Form Encoding & Idempotency-Key)"]
	HC --> HT["Payments::http() (SSRF-Hardened WireHttpTransport)"]
	HT --> API["Stripe REST API (HTTPS)"]
	API -.->|"POST /_payments/webhook/{handle}"| WPR["Payments WebhookProcessor"]
	WPR --> GW
	GW --> SV["StripeSignatureVerifier (HMAC-SHA256 + Rotation)"]
```

---

## Boot & Lazy Registration Lifecycle

1. **Autoloading & Metadata (`PaymentsStripe.info.php` / `__construct()`):** Declares `'autoload' => false, 'singular' => true, 'paymentsDriver' => true` so `Payments` loads it on demand when drivers boot. Registers `Totoglu\PaymentsStripe` -> `src/` via `WireClassLoader`, keeping `PaymentsStripe.info.php` literal and free of `src/` class loading.
2. **Driver Hook (`init()`):** Attaches `addHookAfter('Payments::registerDrivers', ...)` so `StripeGateway` is instantiated only when `Payments\Service\DriverRegistry` initializes on demand.
3. **Runtime Transport Binding:** Resolves `Payments::http()` when `StripeGateway` is constructed, enabling test suites to substitute deterministic HTTP stubs via `Payments::setHttpTransport()`.

---

## Currency Scaling, Forms & Security Boundaries

### `Currency` Minor-Unit Conversion

`StripeGateway::toStripeMinorAmount()` and `fromStripeMinorAmount()` bridge `Currency` `Money` minor-unit scaling (which handles high-precision or varying currency exponents cleanly) with Stripe's integer currency minor-unit conventions before API transmission and after response deserialization.

### URL-Encoded REST Transport (`StripeHttpClient`)

- Serializes nested request structures with `StripeHttpClient::encodeFormParams()` into `application/x-www-form-urlencoded` bodies as required by Stripe v1 APIs.
- Validates `api_base_url` to require `https://` without embedded user credentials before routing every `GET`/`POST`/`DELETE` request through `WireHttpTransport` (DNS pinning, no redirects, CIDR/CGNAT blocking).
- Sends `Idempotency-Key` headers on mutating `POST` requests so transient network retries never produce duplicate charges or subscriptions.

### Webhook Signature Verification (`StripeSignatureVerifier`)

- Extracts Unix timestamp `t` and all `v1` HMAC-SHA256 signatures from `Stripe-Signature`.
- Rejects timestamps outside the configured `webhook_tolerance_seconds` drift window (default `300` seconds) against an injectable clock (`?callable $clock`).
- Computes the expected digest over `"{$t}.{$rawBody}"` and checks every `v1` candidate with constant-time `hash_equals` to support seamless endpoint secret rotation before handing a normalized `WebhookEvent` back to `Payments::webhooks()`.
