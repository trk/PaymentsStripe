# PaymentsStripe API Reference

Public PHP API for `ProcessWire\PaymentsStripe`, `Totoglu\PaymentsStripe\StripeGateway`, `Totoglu\PaymentsStripe\StripeHttpClient`, and `Totoglu\PaymentsStripe\StripeSignatureVerifier`.

---

## Module Facade: `ProcessWire\PaymentsStripe`

Implements `Module`. Module descriptor is declared in `PaymentsStripe.info.php` (`autoload => false`, `singular => true`, `permanent => false`, `paymentsDriver => true`, `requires => ['PHP>=8.4', 'ProcessWire>=3.0.271', 'Payments']`).

| Method | Signature | Description |
|---|---|---|
| `wired` | `public function wired(): void` | Registers `Totoglu\PaymentsStripe` namespace when wired to a `ProcessWire` instance. |
| `init` | `public function init(): void` | Attaches lazy `Payments::registerDrivers` after-hook. |
| `gateway` | `public function gateway(): StripeGateway` | Returns the configured `StripeGateway` driver bound to `Payments::http()`. |

---

## Gateway Driver: `Totoglu\PaymentsStripe\StripeGateway`

Implements `PaymentGatewayInterface`, `SavedSourceGatewayInterface`, `SubscriptionGatewayInterface`, `QuantitySubscriptionGatewayInterface`, `MeteredSubscriptionGatewayInterface`, `MarketplaceGatewayInterface`, `WebhookGatewayInterface`, `InvoiceGatewayInterface`, and `TransactionStatusGatewayInterface`.

### Constructor & Driver Identity

```php
public function __construct(
	?HttpTransportInterface $httpTransport = null,
	?StripeSignatureVerifier $signatureVerifier = null,
)
```

| Method | Return | Value / Notes |
|---|---|---|
| `driverKey()` | `string` | `'stripe'` |
| `driverLabel()` | `string` | `'Stripe'` |
| `http()` | `HttpTransportInterface` | Returns injected transport or resolved `WireHttpTransport`. |
| `capabilities()` | `GatewayCapabilities` | `supportsOnsite`, `supportsOffsite`, `supportsOverlayCheckout`, `supportsSavedSources`, `supportsPartialCapture`, `supportsPartialRefund`, `supportsVoid`, `supportsSubscriptions`, `supportsCustomerPortal`, `supportsZeroAmount` = `true`; `isMerchantOfRecord`, `handlesTaxCalculation`, `handlesInvoicing`, `handlesCurrencyConversion`, `supportsInstallments` = `false`. |
| `configSchema()` | `array` | Defines `secret_key`, `publishable_key`, `webhook_secret`, `capture_method`, `webhook_tolerance_seconds`, `api_base_url`. |

### Currency Minor-Unit Conversion

`StripeGateway` converts between `Currency` `Money` decimals and Stripe integer currency exponents (e.g., 2-decimal vs zero-decimal currencies):

```php
public function toStripeMinorAmount(Money $money): int
public function fromStripeMinorAmount(int $stripeAmount, string $currency): Money
```

### Payment Operations (`PaymentGatewayInterface`)

| Method | Signature | Notes |
|---|---|---|
| `authorize` | `public function authorize(PaymentIntentRequest $request, array $gatewayConfig): TransactionOutcome` | Creates PaymentIntent with manual capture mode. |
| `purchase` | `public function purchase(PaymentIntentRequest $request, array $gatewayConfig): TransactionOutcome` | Creates/confirms PaymentIntent with automatic capture mode (or Hosted Checkout Session / zero-amount SetupIntent). |
| `capture` | `public function capture(TransactionRecord $authTx, ?Money $amount, array $gatewayConfig): TransactionOutcome` | Captures full or partial authorized PaymentIntent amount. |
| `refund` | `public function refund(TransactionRecord $paidTx, ?Money $amount, string $reason, array $gatewayConfig): TransactionOutcome` | Issues full or partial refund against settled charge/PaymentIntent. |
| `void` | `public function void(TransactionRecord $authTx, array $gatewayConfig): TransactionOutcome` | Cancels an uncaptured PaymentIntent authorization. |
| `completeReturn` | `public function completeReturn(TransactionRecord $tx, array $requestData, array $gatewayConfig): TransactionOutcome` | Queries PaymentIntent / Checkout Session state (expanding `latest_charge.balance_transaction`) after 3DS or offsite redirect return. |
| `fetchTransactionStatus` | `public function fetchTransactionStatus(TransactionRecord $tx, array $gatewayConfig): TransactionOutcome` | Queries live Stripe PaymentIntent / Checkout Session / SetupIntent settlement status and balance-transaction fees for stale transaction reconciliation. |

### Invoices & Receipts (`InvoiceGatewayInterface`)

| Method | Signature | Notes |
|---|---|---|
| `fetchInvoice` | `public function fetchInvoice(TransactionRecord $tx, array $gatewayConfig): array` | Fetches invoice metadata (`number`, `invoice_pdf` / `hosted_invoice_url`, tax minor units, status) from Stripe Invoices (`in_...`), Checkout Sessions (`cs_...`), PaymentIntents (`pi_...`), or Charges (`ch_...` / `py_...`), falling back to `latest_charge.receipt_url` when no Stripe Invoice is attached. |

### Saved Sources (`SavedSourceGatewayInterface`)

| Method | Signature | Notes |
|---|---|---|
| `createSetupIntent` | `public function createSetupIntent(array $context, array $gatewayConfig): array` | Creates a Stripe `SetupIntent` for customer card vaulting. |
| `createSource` | `public function createSource(array $sourcePayload, array $gatewayConfig): array` | Attaches/persists a reusable PaymentMethod token for the customer. |
| `deleteSource` | `public function deleteSource(PaymentSourceRecord $source, array $gatewayConfig): bool` | Detaches the PaymentMethod at Stripe. |

### Subscriptions & Customer Portal (`SubscriptionGatewayInterface`)

| Method | Signature | Notes |
|---|---|---|
| `createSubscription` | `public function createSubscription(array $payload, array $gatewayConfig): array` | Creates a Stripe subscription using customer ID and resolved Price/Plan ref. |
| `switchPlan` | `public function switchPlan(string $subscriptionExternalId, string $newPlanRef, array $gatewayConfig): array` | Updates subscription item to `$newPlanRef`. |
| `updateSubscriptionQuantity` | `public function updateSubscriptionQuantity(string $subscriptionExternalId, int $quantity, array $gatewayConfig): array` | Updates seat/unit quantity on the active Stripe subscription item. |
| `pauseSubscription` | `public function pauseSubscription(string $subscriptionExternalId, array $gatewayConfig): array` | Sets `pause_collection` on the Stripe subscription. |
| `resumeSubscription` | `public function resumeSubscription(string $subscriptionExternalId, array $gatewayConfig): array` | Clears `pause_collection` on the Stripe subscription. |
| `cancelSubscription` | `public function cancelSubscription(string $subscriptionExternalId, bool $immediately, array $gatewayConfig): array` | Cancels immediately (`DELETE`) or updates `cancel_at_period_end`. |
| `reactivateSubscription` | `public function reactivateSubscription(string $subscriptionExternalId, array $gatewayConfig): array` | Clears `cancel_at_period_end` on active subscription. |
| `customerPortalUrl` | `public function customerPortalUrl(string $customerExternalId, string $returnUrl, array $gatewayConfig): string` | Creates a Stripe Billing Portal session URL. |

### Metered Billing & Connect Marketplace (`MeteredSubscriptionGatewayInterface` & `MarketplaceGatewayInterface`)

| Method | Signature | Notes |
|---|---|---|
| `reportUsage` | `public function reportUsage(string $subscriptionExternalId, string $meterKey, int $quantity, string $idempotencyKey, array $gatewayConfig, array $context = []): array` | Reports usage via `POST /v1/billing/meter_events` (`event_name`, `stripe_customer_id`, `value`). |
| `createSubMerchantAccount` | `public function createSubMerchantAccount(array $payload, array $gatewayConfig): array` | Creates a Stripe Connect account (`POST /v1/accounts`). |
| `createTransfer` | `public function createTransfer(string $destinationAccountId, Money $amount, string $sourceTransactionRef, array $gatewayConfig, array $metadata = []): array` | Transfers funds to a connected account (`POST /v1/transfers`), plus `transfer_data`/`application_fee_amount`/`transfer_group` support on `PaymentIntentRequest::$splits`. |

### Webhooks (`WebhookGatewayInterface`)

```php
public function verifyAndParseWebhook(string $rawBody, array $headers, array $gatewayConfig): WebhookEvent
```

Verifies the `Stripe-Signature` header via `StripeSignatureVerifier`, inspects the webhook event type and data object, and returns a normalized `WebhookEvent`.

---

## HTTP Client: `Totoglu\PaymentsStripe\StripeHttpClient`

- Constant: `DEFAULT_BASE_URL = 'https://api.stripe.com/v1'`
- HTTP methods: `get`, `post`, `delete`, `request`
- Form encoder: `public static function encodeFormParams(array $params): string`
- Sends `Authorization: Bearer <secret_key>`, attaches `Idempotency-Key` on `POST` calls, validates HTTPS base URLs without embedded credentials, and executes over `HttpTransportInterface`.

---

## Webhook Verifier: `Totoglu\PaymentsStripe\StripeSignatureVerifier`

```php
public function __construct(?callable $clock = null)
public function verify(string $rawBody, string $signatureHeader, string|array $secret, int $toleranceSeconds = 300): void
public static function sign(string $rawBody, string $secret, int $timestamp): string
```

- Parses `t=<unix_ts>,v1=<hex_sig>` tokens from `Stripe-Signature`.
- Supports multiple `v1=` values and rotated secret lists/comma-separated secrets for zero-downtime webhook secret rotation.
- Computes `hash_hmac('sha256', "{$t}.{$rawBody}", $secret)` and verifies with constant-time `hash_equals`.
- Rejects missing, malformed, or expired headers exceeding `$toleranceSeconds` with a `ProcessWire\WireException`.
