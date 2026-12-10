<?php

declare(strict_types=1);

namespace Totoglu\PaymentsStripe;

use ProcessWire\ProcessWire;
use ProcessWire\Wire;
use ProcessWire\WireException;
use ProcessWire\Payments;
use Totoglu\Currency\Support\DecimalMath;
use Totoglu\Currency\Value\Money;
use Totoglu\Payments\Contract\HttpTransportInterface;
use Totoglu\Payments\Contract\InvoiceGatewayInterface;
use Totoglu\Payments\Contract\MarketplaceGatewayInterface;
use Totoglu\Payments\Contract\MeteredSubscriptionGatewayInterface;
use Totoglu\Payments\Contract\PaymentGatewayInterface;
use Totoglu\Payments\Contract\QuantitySubscriptionGatewayInterface;
use Totoglu\Payments\Contract\SavedSourceGatewayInterface;
use Totoglu\Payments\Contract\SubscriptionGatewayInterface;
use Totoglu\Payments\Contract\TransactionStatusGatewayInterface;
use Totoglu\Payments\Contract\WebhookGatewayInterface;
use Totoglu\Payments\Domain\GatewayCapabilities;
use Totoglu\Payments\Domain\PaymentIntentRequest;
use Totoglu\Payments\Domain\PaymentSourceRecord;
use Totoglu\Payments\Domain\TransactionOutcome;
use Totoglu\Payments\Domain\TransactionRecord;
use Totoglu\Payments\Domain\TransactionStatus;
use Totoglu\Payments\Domain\TransactionType;
use Totoglu\Payments\Domain\WebhookEvent;
use Totoglu\Payments\Http\WireHttpTransport;

/**
 * Stripe REST v1 payment gateway driver for `Payments`.
 *
 * Implements PaymentIntents (onsite, 3DS, manual auth/capture, partial capture, void, partial refund),
 * Hosted Checkout Sessions, SetupIntents, Customer PaymentMethods, Subscriptions, Customer Portal,
 * and `Stripe-Signature` HMAC-SHA256 webhook verification and normalization.
 */
final class StripeGateway extends Wire implements
	PaymentGatewayInterface,
	SavedSourceGatewayInterface,
	SubscriptionGatewayInterface,
	QuantitySubscriptionGatewayInterface,
	MeteredSubscriptionGatewayInterface,
	MarketplaceGatewayInterface,
	WebhookGatewayInterface,
	InvoiceGatewayInterface,
	TransactionStatusGatewayInterface
{
	/**
	 * Currencies represented in whole integer units by the Stripe API (zero decimal places).
	 * Note: `ISK` and `UGX` are intentionally omitted because Stripe's API requires two-decimal scaling.
	 *
	 * @var array<string, true>
	 */
	private const array STRIPE_ZERO_DECIMAL_CURRENCIES = [
		'BIF' => true,
		'CLP' => true,
		'DJF' => true,
		'GNF' => true,
		'JPY' => true,
		'KMF' => true,
		'KRW' => true,
		'MGA' => true,
		'PYG' => true,
		'RWF' => true,
		'VND' => true,
		'VUV' => true,
		'XAF' => true,
		'XOF' => true,
		'XPF' => true,
	];

	/**
	 * Currencies represented in thousandths by the Stripe API (three decimal places).
	 *
	 * @var array<string, true>
	 */
	private const array STRIPE_THREE_DECIMAL_CURRENCIES = [
		'BHD' => true,
		'IQD' => true,
		'JOD' => true,
		'KWD' => true,
		'LYD' => true,
		'OMR' => true,
		'TND' => true,
	];

	private const array ALLOWED_REFUND_REASONS = [
		'duplicate' => true,
		'fraudulent' => true,
		'requested_by_customer' => true,
	];

	private const int MAX_WEBHOOK_BODY_BYTES = 2_097_152;

	public function __construct(
		private readonly ?HttpTransportInterface $httpTransport = null,
		private readonly ?StripeSignatureVerifier $signatureVerifier = null,
	) {
		parent::__construct();
	}

	/**
	 * Resolve the active outbound HTTP transport (explicit constructor injection, Payments override, or WireHttpTransport).
	 */
	public function http(): HttpTransportInterface
	{
		if ($this->httpTransport !== null) {
			return $this->httpTransport;
		}

		$payments = Payments::instance($this);
		if ($payments instanceof Payments) {
			return $payments->http();
		}

		$transport = new WireHttpTransport();
		if ($this->wire() instanceof ProcessWire) {
			$this->wire($transport);
		}

		return $transport;
	}

	public function driverKey(): string
	{
		return 'stripe';
	}

	public function driverLabel(): string
	{
		return 'Stripe';
	}

	public function capabilities(): GatewayCapabilities
	{
		return new GatewayCapabilities(
			isMerchantOfRecord: false,
			handlesTaxCalculation: false,
			handlesInvoicing: false,
			handlesCurrencyConversion: false,
			supportsOnsite: true,
			supportsOffsite: true,
			supportsOverlayCheckout: true,
			supportsSavedSources: true,
			supportsPartialCapture: true,
			supportsPartialRefund: true,
			supportsVoid: true,
			supportsSubscriptions: true,
			supportsInstallments: false,
			supportsCustomerPortal: true,
			supportsZeroAmount: true,
		);
	}

	/**
	 * @return array<int|string, array<string, mixed>>
	 */
	public function configSchema(): array
	{
		return [
			[
				'name' => 'secret_key',
				'type' => 'secret',
				'secret' => true,
				'isSecret' => true,
				'secretMasked' => true,
				'required' => true,
				'label' => 'Secret Key',
				'description' => 'Stripe secret key (sk_test_... / sk_live_... / rk_...). Supports $env:VAR references.',
				'columnWidth' => 50,
			],
			[
				'name' => 'publishable_key',
				'type' => 'text',
				'label' => 'Publishable Key',
				'description' => 'Stripe publishable key (pk_test_... / pk_live_...) for client-side payment elements.',
				'columnWidth' => 50,
			],
			[
				'name' => 'webhook_secret',
				'type' => 'secret',
				'secret' => true,
				'isSecret' => true,
				'secretMasked' => true,
				'label' => 'Webhook Signing Secret',
				'description' => 'Endpoint signing secret (whsec_...) for verifying Stripe-Signature headers.',
				'columnWidth' => 50,
			],
			[
				'name' => 'capture_method',
				'type' => 'segmented',
				'label' => 'Default Capture Method',
				'default' => 'automatic',
				'options' => [
					['value' => 'automatic', 'label' => 'Automatic Capture'],
					['value' => 'manual', 'label' => 'Manual Capture'],
				],
				'columnWidth' => 50,
			],
			[
				'name' => 'webhook_tolerance_seconds',
				'type' => 'integer',
				'label' => 'Webhook Tolerance (Seconds)',
				'default' => 300,
				'min' => 1,
				'description' => 'Maximum allowed age of Stripe-Signature timestamps in seconds (default 300, minimum 1).',
				'columnWidth' => 50,
			],
			[
				'name' => 'api_base_url',
				'type' => 'url',
				'label' => 'API Base URL',
				'default' => StripeHttpClient::DEFAULT_BASE_URL,
				'description' => 'Optional HTTPS override defaulting to https://api.stripe.com/v1.',
				'columnWidth' => 50,
			],
		];
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function authorize(PaymentIntentRequest $request, array $gatewayConfig): TransactionOutcome
	{
		return $this->executeIntent($request, $gatewayConfig, 'manual');
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function purchase(PaymentIntentRequest $request, array $gatewayConfig): TransactionOutcome
	{
		return $this->executeIntent($request, $gatewayConfig, 'automatic');
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function capture(TransactionRecord $authTx, ?Money $amount, array $gatewayConfig): TransactionOutcome
	{
		$piId = $this->assertValidStripeId($this->resolvePaymentIntentIdOrLookup($authTx, $gatewayConfig), 'PaymentIntent');

		if ($amount !== null) {
			if ($amount->currency !== $authTx->paymentAmount->currency) {
				throw new WireException(
					"Capture currency '{$amount->currency}' does not match transaction currency '{$authTx->paymentAmount->currency}'."
				);
			}
			if ($amount->amountMinor <= 0) {
				throw new WireException('Capture amount must be positive.');
			}
			if ($authTx->paymentAmount->amountMinor > 0 && $amount->amountMinor > $authTx->paymentAmount->amountMinor) {
				throw new WireException('Capture amount cannot exceed authorized transaction amount.');
			}
		}

		$params = [
			'expand' => ['latest_charge.balance_transaction'],
		];
		if ($amount !== null) {
			$params['amount_to_capture'] = $this->toStripeMinorAmount($amount);
		}

		$pi = $this->client()->post(
			'/payment_intents/' . rawurlencode($piId) . '/capture',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey('')
		);

		$status = strtolower(trim((string) ($pi['status'] ?? '')));
		$currency = $this->resolveCurrencyCode($pi['currency'] ?? null, $authTx->paymentAmount->currency);

		if ($status === 'succeeded') {
			$settledAmount = $amount;
			if ($settledAmount === null) {
				$rawReceived = (int) ($pi['amount_received'] ?? ($pi['amount'] ?? 0));
				$settledAmount = $rawReceived > 0
					? $this->fromStripeMinorAmount($rawReceived, $currency)
					: $authTx->paymentAmount;
			}
			$latestCharge = $this->extractLatestChargeFromPaymentIntent($pi);
			[$feeMinor, $netMinor] = $latestCharge !== null
				? $this->extractBalanceTransactionFees($latestCharge, $currency)
				: [0, 0];

			return new TransactionOutcome(
				status: TransactionStatus::Success,
				externalReference: (string) ($pi['id'] ?? $piId),
				message: 'Stripe payment captured.',
				settledAmount: $settledAmount,
				rawResponse: $pi,
				feeMinor: $feeMinor,
				netMinor: $netMinor,
			);
		}

		if ($status === 'processing') {
			return new TransactionOutcome(
				status: TransactionStatus::Processing,
				externalReference: (string) ($pi['id'] ?? $piId),
				message: 'Stripe capture is processing.',
				rawResponse: $pi,
			);
		}

		return new TransactionOutcome(
			status: $status === 'canceled' ? TransactionStatus::Canceled : TransactionStatus::Failed,
			externalReference: (string) ($pi['id'] ?? $piId),
			message: $this->extractPaymentErrorMessage($pi, 'Stripe capture failed.'),
			rawResponse: $pi,
		);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function refund(TransactionRecord $paidTx, ?Money $amount, string $reason, array $gatewayConfig): TransactionOutcome
	{
		$piId = $this->resolvePaymentIntentIdOrLookup($paidTx, $gatewayConfig);
		$rawRef = trim($paidTx->externalReference);

		$params = [];
		if ($piId !== '' && !str_starts_with($piId, 'ch_')) {
			$params['payment_intent'] = $this->assertValidStripeId($piId, 'PaymentIntent');
		} elseif (str_starts_with($rawRef, 'ch_')) {
			$params['charge'] = $this->assertValidStripeId($rawRef, 'Charge');
		} elseif ($rawRef !== '') {
			$params['payment_intent'] = $this->assertValidStripeId($rawRef, 'PaymentIntent');
		} else {
			throw new WireException('Cannot refund Stripe transaction without a PaymentIntent or Charge reference.');
		}

		if ($amount !== null) {
			if ($amount->currency !== $paidTx->paymentAmount->currency) {
				throw new WireException(
					"Refund currency '{$amount->currency}' does not match transaction currency '{$paidTx->paymentAmount->currency}'."
				);
			}
			if ($amount->amountMinor <= 0) {
				throw new WireException('Refund amount must be positive.');
			}
			if ($paidTx->paymentAmount->amountMinor > 0 && $amount->amountMinor > $paidTx->paymentAmount->amountMinor) {
				throw new WireException('Refund amount cannot exceed settled transaction amount.');
			}
			$params['amount'] = $this->toStripeMinorAmount($amount);
		}

		$cleanReason = trim($reason);
		if ($cleanReason !== '') {
			$normReason = strtolower($cleanReason);
			if (isset(self::ALLOWED_REFUND_REASONS[$normReason])) {
				$params['reason'] = $normReason;
			} else {
				$params['reason'] = 'requested_by_customer';
				$params['metadata'] = ['reason' => substr($cleanReason, 0, 500)];
			}
		}

		$refund = $this->client()->post(
			'/refunds',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey('')
		);

		$refundStatus = strtolower(trim((string) ($refund['status'] ?? '')));
		$mappedStatus = match ($refundStatus) {
			'succeeded' => TransactionStatus::Success,
			'pending', 'requires_action' => TransactionStatus::Pending,
			'canceled' => TransactionStatus::Canceled,
			default => TransactionStatus::Failed,
		};

		$currency = $this->resolveCurrencyCode($refund['currency'] ?? null, $paidTx->paymentAmount->currency);
		$settled = $amount;
		if ($settled === null && isset($refund['amount']) && is_numeric($refund['amount'])) {
			$settled = $this->fromStripeMinorAmount((int) $refund['amount'], $currency);
		}

		$failureReason = trim((string) ($refund['failure_reason'] ?? ''));

		return new TransactionOutcome(
			status: $mappedStatus,
			externalReference: (string) ($refund['id'] ?? ''),
			message: $mappedStatus === TransactionStatus::Failed && $failureReason !== ''
				? "Stripe refund failed: {$failureReason}"
				: ($cleanReason !== '' ? "Stripe refund processed: {$cleanReason}" : 'Stripe refund processed.'),
			settledAmount: $settled,
			rawResponse: $refund,
		);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function void(TransactionRecord $authTx, array $gatewayConfig): TransactionOutcome
	{
		$piId = $this->assertValidStripeId($this->resolvePaymentIntentIdOrLookup($authTx, $gatewayConfig), 'PaymentIntent');

		$pi = $this->client()->post(
			'/payment_intents/' . rawurlencode($piId) . '/cancel',
			$gatewayConfig,
			[],
			$this->resolveIdempotencyKey('')
		);

		$status = strtolower(trim((string) ($pi['status'] ?? '')));

		return new TransactionOutcome(
			status: $status === 'canceled' ? TransactionStatus::Success : TransactionStatus::Failed,
			externalReference: (string) ($pi['id'] ?? $piId),
			message: $status === 'canceled'
				? 'Stripe authorization voided.'
				: $this->extractPaymentErrorMessage($pi, 'Failed to cancel Stripe authorization.'),
			rawResponse: $pi,
		);
	}

	/**
	 * @param array<string, mixed> $requestData
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function completeReturn(TransactionRecord $tx, array $requestData, array $gatewayConfig): TransactionOutcome
	{
		$extRef = trim($tx->externalReference);
		$storedSessionId = is_string($tx->responseData['checkout_session_id'] ?? null)
			? trim($tx->responseData['checkout_session_id'])
			: '';
		$storedPiId = is_string($tx->responseData['payment_intent'] ?? null)
			? trim($tx->responseData['payment_intent'])
			: '';

		$reqSessionId = $this->scalarString($requestData['session_id'] ?? null);
		$reqSetupIntentId = $this->scalarString($requestData['setup_intent'] ?? null);
		$reqPaymentIntentId = $this->scalarString($requestData['payment_intent'] ?? null);

		if ($extRef !== '') {
			$authoritativeId = $this->assertValidStripeId($extRef, 'transaction reference');

			if (
				$reqSessionId !== ''
				&& $reqSessionId !== $authoritativeId
				&& ($storedSessionId === '' || $reqSessionId !== $storedSessionId)
			) {
				throw new WireException('Return session_id does not match transaction reference.');
			}
			if ($reqSetupIntentId !== '' && $reqSetupIntentId !== $authoritativeId) {
				throw new WireException('Return setup_intent does not match transaction reference.');
			}
			if ($reqPaymentIntentId !== '') {
				if (str_starts_with($authoritativeId, 'cs_')) {
					if ($storedPiId !== '' && $reqPaymentIntentId !== $storedPiId) {
						throw new WireException('Return payment_intent does not match checkout session transaction.');
					}
				} elseif ($reqPaymentIntentId !== $authoritativeId) {
					throw new WireException('Return payment_intent does not match transaction reference.');
				}
			}

			if (str_starts_with($authoritativeId, 're_')) {
				$refund = $this->client()->get(
					'/refunds/' . rawurlencode($authoritativeId),
					$gatewayConfig
				);
				$refStatus = strtolower(trim((string) ($refund['status'] ?? '')));
				$mappedRefStatus = match ($refStatus) {
					'succeeded' => TransactionStatus::Success,
					'failed' => TransactionStatus::Failed,
					'canceled' => TransactionStatus::Canceled,
					default => TransactionStatus::Pending,
				};

				return new TransactionOutcome(
					status: $mappedRefStatus,
					externalReference: (string) ($refund['id'] ?? $authoritativeId),
					message: 'Stripe refund status: ' . ($refStatus !== '' ? $refStatus : 'pending') . '.',
					settledAmount: $mappedRefStatus === TransactionStatus::Success ? $tx->paymentAmount : null,
					rawResponse: $refund,
				);
			}

			if (str_starts_with($authoritativeId, 'cs_')) {
				$session = $this->client()->get(
					'/checkout/sessions/' . rawurlencode($authoritativeId) . '?expand[]=payment_intent&expand[]=payment_intent.latest_charge.balance_transaction',
					$gatewayConfig
				);

				return $this->mapCheckoutSessionReturn($session, $authoritativeId, $requestData, $tx, $gatewayConfig);
			}

			if (str_starts_with($authoritativeId, 'seti_')) {
				$setupIntent = $this->client()->get(
					'/setup_intents/' . rawurlencode($authoritativeId),
					$gatewayConfig
				);

				return $this->verifySetupIntentReturn($setupIntent, $authoritativeId, $tx, $gatewayConfig);
			}

			$pi = $this->client()->get(
				'/payment_intents/' . rawurlencode($authoritativeId) . '?expand[]=latest_charge.balance_transaction',
				$gatewayConfig
			);

			return $this->verifyPaymentIntentReturn($pi, $authoritativeId, $tx, $gatewayConfig);
		}

		if ($reqSessionId !== '') {
			$targetCsId = $this->assertValidStripeId($reqSessionId, 'Checkout Session');
			if (!str_starts_with($targetCsId, 'cs_')) {
				throw new WireException('Invalid Stripe Checkout Session identifier.');
			}
			$session = $this->client()->get(
				'/checkout/sessions/' . rawurlencode($targetCsId) . '?expand[]=payment_intent&expand[]=payment_intent.latest_charge.balance_transaction',
				$gatewayConfig
			);

			return $this->mapCheckoutSessionReturn($session, $targetCsId, $requestData, $tx, $gatewayConfig, true);
		}

		if ($reqSetupIntentId !== '') {
			$targetSetiId = $this->assertValidStripeId($reqSetupIntentId, 'SetupIntent');
			if (!str_starts_with($targetSetiId, 'seti_')) {
				throw new WireException('Invalid Stripe SetupIntent identifier.');
			}
			$setupIntent = $this->client()->get(
				'/setup_intents/' . rawurlencode($targetSetiId),
				$gatewayConfig
			);

			return $this->verifySetupIntentReturn($setupIntent, $targetSetiId, $tx, $gatewayConfig, true);
		}

		if ($reqPaymentIntentId !== '') {
			$targetPiId = $this->assertValidStripeId($reqPaymentIntentId, 'PaymentIntent');
			if (!str_starts_with($targetPiId, 'pi_')) {
				throw new WireException('Invalid Stripe PaymentIntent identifier.');
			}
			$pi = $this->client()->get(
				'/payment_intents/' . rawurlencode($targetPiId) . '?expand[]=latest_charge.balance_transaction',
				$gatewayConfig
			);

			return $this->verifyPaymentIntentReturn($pi, $targetPiId, $tx, $gatewayConfig, true);
		}

		throw new WireException('Cannot complete Stripe return without a PaymentIntent or Checkout Session reference.');
	}

	/**
	 * Query live Stripe settlement status (`GET /checkout/sessions/{id}`, `/payment_intents/{id}`, or `/setup_intents/{id}`)
	 * for stale transaction reconciliation.
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function fetchTransactionStatus(TransactionRecord $tx, array $gatewayConfig): TransactionOutcome
	{
		return $this->completeReturn($tx, [], $gatewayConfig);
	}

	/**
	 * Fetch up-to-date Stripe invoice or charge receipt metadata (`invoiceNumber`, `invoicePdfUrl`,
	 * `taxMinor`, `status`) from a Stripe Invoice (`in_...`), Checkout Session (`cs_...`),
	 * PaymentIntent (`pi_...`), or Charge (`ch_...` / `py_...`).
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @return array{
	 *   invoiceNumber: string,
	 *   invoicePdfUrl: string,
	 *   taxMinor: ?int,
	 *   status: ?TransactionStatus
	 * }
	 * @throws WireException
	 */
	public function fetchInvoice(TransactionRecord $tx, array $gatewayConfig): array
	{
		$fallbackCurrency = $tx->paymentAmount->currency;

		$explicitInvoiceId = $this->resolveStripeInvoiceId($tx);
		if ($explicitInvoiceId !== '') {
			return $this->fetchStripeInvoiceObject($explicitInvoiceId, $fallbackCurrency, $gatewayConfig);
		}

		$extRef = trim($tx->externalReference);
		if ($extRef === '' && is_string($tx->responseData['checkout_session_id'] ?? null)) {
			$extRef = trim($tx->responseData['checkout_session_id']);
		}
		if ($extRef === '' && is_string($tx->responseData['payment_intent'] ?? null)) {
			$extRef = trim($tx->responseData['payment_intent']);
		}

		if ($extRef === '') {
			throw new WireException('Stripe invoice lookup requires a valid invoice, PaymentIntent, Checkout Session, or Charge reference.');
		}

		$cleanRef = $this->assertValidStripeId($extRef, 'Stripe reference');

		if (str_starts_with($cleanRef, 'seti_')) {
			return [
				'invoiceNumber' => '',
				'invoicePdfUrl' => '',
				'taxMinor' => null,
				'status' => null,
			];
		}

		if (str_starts_with($cleanRef, 'cs_')) {
			$session = $this->client()->get(
				'/checkout/sessions/' . rawurlencode($cleanRef) . '?expand[]=invoice&expand[]=payment_intent.latest_charge',
				$gatewayConfig
			);

			return $this->extractInvoiceFromCheckoutSession($session, $fallbackCurrency, $gatewayConfig);
		}

		if (str_starts_with($cleanRef, 'pi_')) {
			$pi = $this->client()->get(
				'/payment_intents/' . rawurlencode($cleanRef) . '?expand[]=latest_charge',
				$gatewayConfig
			);

			return $this->extractInvoiceFromPaymentIntent($pi, $fallbackCurrency, $gatewayConfig);
		}

		if (str_starts_with($cleanRef, 'ch_') || str_starts_with($cleanRef, 'py_')) {
			$charge = $this->client()->get(
				'/charges/' . rawurlencode($cleanRef),
				$gatewayConfig
			);

			return $this->extractInvoiceFromCharge($charge, $fallbackCurrency, $gatewayConfig);
		}

		throw new WireException('Stripe invoice lookup requires a valid invoice, PaymentIntent, Checkout Session, or Charge reference.');
	}

	private function resolveStripeInvoiceId(TransactionRecord $tx): string
	{
		$candidates = [
			$tx->externalReference,
			$tx->responseData['invoice_id'] ?? null,
			$tx->responseData['invoice'] ?? null,
		];
		foreach ($candidates as $cand) {
			if (is_string($cand)) {
				$clean = trim($cand);
				if ($clean !== '' && str_starts_with($clean, 'in_')) {
					return $this->assertValidStripeId($clean, 'Invoice');
				}
			} elseif (is_array($cand) && is_string($cand['id'] ?? null)) {
				$clean = trim($cand['id']);
				if ($clean !== '' && str_starts_with($clean, 'in_')) {
					return $this->assertValidStripeId($clean, 'Invoice');
				}
			}
		}

		return '';
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @return array{invoiceNumber: string, invoicePdfUrl: string, taxMinor: ?int, status: ?TransactionStatus}
	 * @throws WireException
	 */
	private function fetchStripeInvoiceObject(string $invoiceId, string $fallbackCurrency, array $gatewayConfig): array
	{
		$cleanId = $this->assertValidStripeId($invoiceId, 'Invoice');
		$invoice = $this->client()->get('/invoices/' . rawurlencode($cleanId), $gatewayConfig);

		return $this->extractStripeInvoiceResult($invoice, $fallbackCurrency);
	}

	/**
	 * @param array<string, mixed> $invoice
	 * @return array{invoiceNumber: string, invoicePdfUrl: string, taxMinor: ?int, status: ?TransactionStatus}
	 */
	private function extractStripeInvoiceResult(array $invoice, string $fallbackCurrency): array
	{
		$invoiceNumber = trim((string) ($invoice['number'] ?? ''));
		$invoicePdfUrl = trim((string) ($invoice['invoice_pdf'] ?? ''));
		if ($invoicePdfUrl === '') {
			$invoicePdfUrl = trim((string) ($invoice['hosted_invoice_url'] ?? ''));
		}

		$currency = $this->resolveCurrencyCode($invoice['currency'] ?? null, $fallbackCurrency);
		$taxStripe = $this->extractInvoiceTaxStripeAmount($invoice);
		$taxMinor = $currency !== ''
			? $this->fromStripeMinorToWireMinor($taxStripe, $currency)
			: $taxStripe;

		$rawStatus = strtolower(trim((string) ($invoice['status'] ?? '')));
		$status = match ($rawStatus) {
			'paid' => TransactionStatus::Success,
			'void', 'uncollectible' => TransactionStatus::Canceled,
			'open', 'draft' => TransactionStatus::Pending,
			default => null,
		};

		return [
			'invoiceNumber' => $invoiceNumber,
			'invoicePdfUrl' => $invoicePdfUrl,
			'taxMinor' => $taxMinor,
			'status' => $status,
		];
	}

	/**
	 * @param array<string, mixed> $session
	 * @param array<string, mixed> $gatewayConfig
	 * @return array{invoiceNumber: string, invoicePdfUrl: string, taxMinor: ?int, status: ?TransactionStatus}
	 * @throws WireException
	 */
	private function extractInvoiceFromCheckoutSession(array $session, string $fallbackCurrency, array $gatewayConfig): array
	{
		$currency = $this->resolveCurrencyCode($session['currency'] ?? null, $fallbackCurrency);
		$sessionTaxStripe = isset($session['total_details']['amount_tax']) && is_numeric($session['total_details']['amount_tax'])
			? max(0, (int) $session['total_details']['amount_tax'])
			: null;
		$sessionTaxMinor = $sessionTaxStripe !== null && $currency !== ''
			? $this->fromStripeMinorToWireMinor($sessionTaxStripe, $currency)
			: $sessionTaxStripe;

		if (is_array($session['invoice'] ?? null) && $session['invoice'] !== []) {
			$res = $this->extractStripeInvoiceResult($session['invoice'], $currency);
			if (($res['taxMinor'] === null || $res['taxMinor'] === 0) && $sessionTaxMinor !== null && $sessionTaxMinor > 0) {
				$res['taxMinor'] = $sessionTaxMinor;
			}

			return $res;
		}

		if (is_string($session['invoice'] ?? null) && str_starts_with(trim($session['invoice']), 'in_')) {
			$res = $this->fetchStripeInvoiceObject(trim($session['invoice']), $currency, $gatewayConfig);
			if (($res['taxMinor'] === null || $res['taxMinor'] === 0) && $sessionTaxMinor !== null && $sessionTaxMinor > 0) {
				$res['taxMinor'] = $sessionTaxMinor;
			}

			return $res;
		}

		$invoiceNumber = '';
		$invoicePdfUrl = '';
		$pi = is_array($session['payment_intent'] ?? null) ? $session['payment_intent'] : null;
		if ($pi !== null) {
			$charge = $this->extractLatestChargeFromPaymentIntent($pi);
			if ($charge !== null) {
				$invoiceNumber = trim((string) ($charge['receipt_number'] ?? ''));
				$invoicePdfUrl = trim((string) ($charge['receipt_url'] ?? ''));
			}
		}

		$sessionStatus = strtolower(trim((string) ($session['status'] ?? '')));
		$paymentStatus = strtolower(trim((string) ($session['payment_status'] ?? '')));
		$status = match (true) {
			$sessionStatus === 'complete' && in_array($paymentStatus, ['paid', 'no_payment_required'], true) => TransactionStatus::Success,
			$sessionStatus === 'expired' => TransactionStatus::Canceled,
			default => null,
		};

		return [
			'invoiceNumber' => $invoiceNumber,
			'invoicePdfUrl' => $invoicePdfUrl,
			'taxMinor' => $sessionTaxMinor,
			'status' => $status,
		];
	}

	/**
	 * @param array<string, mixed> $pi
	 * @param array<string, mixed> $gatewayConfig
	 * @return array{invoiceNumber: string, invoicePdfUrl: string, taxMinor: ?int, status: ?TransactionStatus}
	 * @throws WireException
	 */
	private function extractInvoiceFromPaymentIntent(array $pi, string $fallbackCurrency, array $gatewayConfig): array
	{
		if (is_array($pi['invoice'] ?? null) && $pi['invoice'] !== []) {
			return $this->extractStripeInvoiceResult($pi['invoice'], $fallbackCurrency);
		}
		if (is_string($pi['invoice'] ?? null) && str_starts_with(trim($pi['invoice']), 'in_')) {
			return $this->fetchStripeInvoiceObject(trim($pi['invoice']), $fallbackCurrency, $gatewayConfig);
		}

		$charge = $this->extractLatestChargeFromPaymentIntent($pi);
		if ($charge !== null && is_string($charge['invoice'] ?? null) && str_starts_with(trim($charge['invoice']), 'in_')) {
			return $this->fetchStripeInvoiceObject(trim($charge['invoice']), $fallbackCurrency, $gatewayConfig);
		}
		$invoiceNumber = $charge !== null ? trim((string) ($charge['receipt_number'] ?? '')) : '';
		$invoicePdfUrl = $charge !== null ? trim((string) ($charge['receipt_url'] ?? '')) : '';

		$rawStatus = strtolower(trim((string) ($pi['status'] ?? '')));
		$status = match ($rawStatus) {
			'succeeded' => TransactionStatus::Success,
			'canceled' => TransactionStatus::Canceled,
			'processing' => TransactionStatus::Processing,
			default => null,
		};

		return [
			'invoiceNumber' => $invoiceNumber,
			'invoicePdfUrl' => $invoicePdfUrl,
			'taxMinor' => null,
			'status' => $status,
		];
	}

	/**
	 * @param array<string, mixed> $charge
	 * @param array<string, mixed> $gatewayConfig
	 * @return array{invoiceNumber: string, invoicePdfUrl: string, taxMinor: ?int, status: ?TransactionStatus}
	 * @throws WireException
	 */
	private function extractInvoiceFromCharge(array $charge, string $fallbackCurrency, array $gatewayConfig): array
	{
		if (is_string($charge['invoice'] ?? null) && str_starts_with(trim($charge['invoice']), 'in_')) {
			return $this->fetchStripeInvoiceObject(trim($charge['invoice']), $fallbackCurrency, $gatewayConfig);
		}

		$rawStatus = strtolower(trim((string) ($charge['status'] ?? '')));
		$status = match ($rawStatus) {
			'succeeded' => TransactionStatus::Success,
			'failed' => TransactionStatus::Failed,
			'pending' => TransactionStatus::Pending,
			default => null,
		};

		return [
			'invoiceNumber' => trim((string) ($charge['receipt_number'] ?? '')),
			'invoicePdfUrl' => trim((string) ($charge['receipt_url'] ?? '')),
			'taxMinor' => null,
			'status' => $status,
		];
	}

	/**
	 * @param array<string, mixed> $pi
	 * @return ?array<string, mixed>
	 */
	private function extractLatestChargeFromPaymentIntent(array $pi): ?array
	{
		if (is_array($pi['latest_charge'] ?? null)) {
			return $pi['latest_charge'];
		}
		if (is_array($pi['charges']['data'][0] ?? null)) {
			return $pi['charges']['data'][0];
		}

		return null;
	}

	/**
	 * @param array<string, mixed> $context
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function createSetupIntent(array $context, array $gatewayConfig): array
	{
		$customerId = $this->resolveOrCreateCustomer($context, $gatewayConfig);
		$rawUsage = strtolower(trim((string) ($context['usage'] ?? 'off_session')));
		$params = [
			'usage' => in_array($rawUsage, ['on_session', 'off_session'], true) ? $rawUsage : 'off_session',
		];

		if ($customerId !== '') {
			$params['customer'] = $customerId;
		}

		if (is_array($context['payment_method_types'] ?? null) && $context['payment_method_types'] !== []) {
			$params['payment_method_types'] = array_values(array_map('strval', $context['payment_method_types']));
		} else {
			$params['automatic_payment_methods'] = ['enabled' => true];
		}

		$metadata = $this->normalizeMetadata(is_array($context['metadata'] ?? null) ? $context['metadata'] : []);
		if (isset($context['contact_id']) && is_string($context['contact_id']) && trim($context['contact_id']) !== '') {
			$metadata['contact_id'] = trim($context['contact_id']);
		}
		if (isset($context['user_id']) && is_numeric($context['user_id']) && (int) $context['user_id'] > 0) {
			$metadata['user_id'] = (string) ((int) $context['user_id']);
		}
		if ($metadata !== []) {
			$params['metadata'] = $metadata;
		}

		$setupIntent = $this->client()->post(
			'/setup_intents',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey((string) ($context['idempotency_key'] ?? ''))
		);

		return [
			'setupIntentId' => (string) ($setupIntent['id'] ?? ''),
			'clientSecret' => (string) ($setupIntent['client_secret'] ?? ''),
			'status' => (string) ($setupIntent['status'] ?? ''),
			'customerId' => $this->extractStripeObjectId($setupIntent['customer'] ?? null) ?: $customerId,
			'publishableKey' => trim((string) ($gatewayConfig['publishable_key'] ?? '')),
		];
	}

	/**
	 * @param array<string, mixed> $sourcePayload
	 * @param array<string, mixed> $gatewayConfig
	 * @return array{
	 *   token: string,
	 *   brand: string,
	 *   last4: string,
	 *   exp_month: int,
	 *   exp_year: int,
	 *   label: string,
	 *   meta: array<string, mixed>
	 * }
	 * @throws WireException
	 */
	public function createSource(array $sourcePayload, array $gatewayConfig): array
	{
		$pmId = trim((string) (
			$sourcePayload['payment_method']
			?? $sourcePayload['payment_method_id']
			?? $sourcePayload['token']
			?? ''
		));
		$setupIntentId = trim((string) ($sourcePayload['setup_intent'] ?? $sourcePayload['setup_intent_id'] ?? ''));

		$resolvedCustomer = $this->resolveOrCreateCustomer($sourcePayload, $gatewayConfig);

		if ($pmId === '' && $setupIntentId !== '') {
			$cleanSeti = $this->assertValidStripeId($setupIntentId, 'SetupIntent');
			$seti = $this->client()->get('/setup_intents/' . rawurlencode($cleanSeti), $gatewayConfig);
			$pmId = $this->extractStripeObjectId($seti['payment_method'] ?? null);
			if ($resolvedCustomer === '') {
				$resolvedCustomer = $this->extractStripeObjectId($seti['customer'] ?? null);
			}
		}

		$pmId = $this->assertValidStripeId($pmId, 'payment_method');

		$pm = $this->client()->get('/payment_methods/' . rawurlencode($pmId), $gatewayConfig);
		$existingCustomer = is_string($pm['customer'] ?? null) ? trim($pm['customer']) : '';

		if ($resolvedCustomer === '' && $existingCustomer === '') {
			$resolvedCustomer = $this->createStripeCustomer($sourcePayload, $gatewayConfig);
		}

		$targetCustomer = $resolvedCustomer !== '' ? $resolvedCustomer : $existingCustomer;
		if ($targetCustomer !== '' && $existingCustomer !== $targetCustomer) {
			$pm = $this->client()->post(
				'/payment_methods/' . rawurlencode($pmId) . '/attach',
				$gatewayConfig,
				['customer' => $targetCustomer],
				$this->resolveIdempotencyKey('')
			);
			$existingCustomer = is_string($pm['customer'] ?? null) ? trim($pm['customer']) : $targetCustomer;
		}

		$card = is_array($pm['card'] ?? null) ? $pm['card'] : [];
		$methodType = strtolower(trim((string) ($pm['type'] ?? 'card')));
		$brand = strtolower(trim((string) ($card['brand'] ?? ($sourcePayload['brand'] ?? $methodType))));
		if ($brand === '') {
			$brand = 'card';
		}

		$last4Raw = (string) ($card['last4'] ?? ($sourcePayload['last4'] ?? ''));
		$last4 = substr(preg_replace('/\D/', '', $last4Raw) ?? '', -4);
		$expMonth = max(0, min(12, (int) ($card['exp_month'] ?? ($sourcePayload['exp_month'] ?? 0))));
		$expYear = max(0, (int) ($card['exp_year'] ?? ($sourcePayload['exp_year'] ?? 0)));

		$customLabel = trim((string) ($sourcePayload['label'] ?? ''));
		$label = $customLabel !== ''
			? $customLabel
			: ($last4 !== '' ? (strtoupper($brand) . ' •••• ' . $last4) : strtoupper($brand));

		return [
			'token' => (string) ($pm['id'] ?? $pmId),
			'brand' => $brand,
			'last4' => $last4,
			'exp_month' => $expMonth,
			'exp_year' => $expYear,
			'label' => $label,
			'meta' => [
				'stripe_customer_id' => $existingCustomer,
				'payment_method_type' => $methodType,
				'fingerprint' => (string) ($card['fingerprint'] ?? ''),
			],
		];
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function deleteSource(PaymentSourceRecord $source, array $gatewayConfig): bool
	{
		$pmId = $this->assertValidStripeId($source->token, 'payment_method');

		$this->client()->post(
			'/payment_methods/' . rawurlencode($pmId) . '/detach',
			$gatewayConfig,
			[],
			$this->resolveIdempotencyKey('')
		);

		return true;
	}

	/**
	 * @param array<string, mixed> $payload
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function createSubscription(array $payload, array $gatewayConfig): array
	{
		if (
			empty($payload['customer'])
			&& empty($payload['external_customer_id'])
			&& is_array($payload['payment_source_meta'] ?? null)
			&& is_string($payload['payment_source_meta']['stripe_customer_id'] ?? null)
			&& trim($payload['payment_source_meta']['stripe_customer_id']) !== ''
		) {
			$payload['external_customer_id'] = trim($payload['payment_source_meta']['stripe_customer_id']);
		}
		$customerId = $this->resolveOrCreateCustomer($payload, $gatewayConfig, true);
		$priceId = trim((string) ($payload['price_id'] ?? ($payload['plan_ref'] ?? ($payload['price'] ?? ''))));
		$customItems = is_array($payload['items'] ?? null) ? $payload['items'] : [];

		if ($customItems === [] && $priceId === '') {
			throw new WireException('Stripe subscription requires price_id or plan_ref.');
		}

		$params = [
			'customer' => $customerId,
			'expand' => ['latest_invoice'],
			'items' => $customItems !== []
				? $customItems
				: [
					[
						'price' => $priceId,
						'quantity' => max(1, (int) ($payload['quantity'] ?? 1)),
					],
				],
		];

		$createdInvoiceItemId = '';
		$subIdempKey = $this->resolveIdempotencyKey((string) ($payload['idempotency_key'] ?? ''));
		$setupFeeMinor = max(0, (int) ($payload['setup_fee_minor'] ?? 0));
		$subCurrency = strtoupper(trim((string) ($payload['currency'] ?? '')));
		if ($setupFeeMinor > 0 && strlen($subCurrency) === 3) {
			$setupMoney = Money::fromMinor($setupFeeMinor, $subCurrency);
			$setupAmountStripe = $this->toStripeMinorAmount($setupMoney);
			$metadata = is_array($payload['metadata'] ?? null) ? $payload['metadata'] : [];
			$setupPriceId = trim((string) ($payload['setup_fee_price_id'] ?? $metadata['setup_fee_price_id'] ?? ''));
			$setupProductId = trim((string) ($payload['setup_fee_product_id'] ?? $metadata['setup_fee_product_id'] ?? ''));
			if ($setupPriceId !== '') {
				$params['add_invoice_items'] = [
					['price' => $setupPriceId],
				];
			} elseif ($setupProductId !== '') {
				$params['add_invoice_items'] = [
					[
						'price_data' => [
							'currency' => strtolower($subCurrency),
							'product' => $setupProductId,
							'unit_amount' => $setupAmountStripe,
						],
					],
				];
			} else {
				$setupLabel = trim((string) ($payload['setup_fee_label'] ?? $metadata['setup_fee_label'] ?? 'Setup Fee'));
				$setupIdempKey = $subIdempKey !== '' ? ($subIdempKey . ':setup_fee') : '';
				$invItemResp = $this->client()->post('/invoiceitems', $gatewayConfig, [
					'customer' => $customerId,
					'amount' => $setupAmountStripe,
					'currency' => strtolower($subCurrency),
					'description' => $setupLabel !== '' ? $setupLabel : 'Setup Fee',
				], $setupIdempKey);
				$createdInvoiceItemId = trim((string) ($invItemResp['id'] ?? ''));
			}
		}

		$defaultPm = trim((string) (
			$payload['default_payment_method']
			?? $payload['payment_method']
			?? $payload['payment_source_token']
			?? ''
		));
		if ($defaultPm !== '') {
			$params['default_payment_method'] = $defaultPm;
		}

		$paymentBehavior = trim((string) ($payload['payment_behavior'] ?? 'default_incomplete'));
		if ($paymentBehavior !== '') {
			$params['payment_behavior'] = $paymentBehavior;
		}

		$rawTrialDays = $payload['trial_period_days'] ?? ($payload['trial_days'] ?? null);
		if (isset($payload['trial_end']) && is_numeric($payload['trial_end']) && (int) $payload['trial_end'] > 0) {
			$params['trial_end'] = (int) $payload['trial_end'];
		} elseif ($rawTrialDays !== null && is_numeric($rawTrialDays) && (int) $rawTrialDays > 0) {
			$params['trial_period_days'] = (int) $rawTrialDays;
		}

		$metadata = $this->normalizeMetadata(is_array($payload['metadata'] ?? null) ? $payload['metadata'] : []);
		if ($metadata !== []) {
			$params['metadata'] = $metadata;
		}

		try {
			$sub = $this->client()->post(
				'/subscriptions',
				$gatewayConfig,
				$params,
				$subIdempKey
			);
		} catch (\Throwable $e) {
			if ($createdInvoiceItemId !== '') {
				try {
					$this->client()->delete('/invoiceitems/' . rawurlencode($createdInvoiceItemId), $gatewayConfig);
				} catch (\Throwable) {
					// Best-effort cleanup; preserve the primary subscription creation failure.
				}
			}
			throw $e;
		}

		return $this->formatSubscriptionResult($sub, $priceId);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function switchPlan(string $subscriptionExternalId, string $newPlanRef, array $gatewayConfig): array
	{
		$subId = $this->assertValidStripeId($subscriptionExternalId, 'Subscription');
		$priceId = trim($newPlanRef);
		if ($priceId === '') {
			throw new WireException('New plan reference is required for plan switching.');
		}

		$existing = $this->client()->get('/subscriptions/' . rawurlencode($subId), $gatewayConfig);
		$itemId = trim((string) ($existing['items']['data'][0]['id'] ?? ''));
		if ($itemId === '') {
			throw new WireException("Stripe subscription '{$subId}' has no active subscription item to update.");
		}

		$prorationBehavior = array_key_exists('_prorate', $gatewayConfig) && !$gatewayConfig['_prorate']
			? 'none'
			: 'create_prorations';

		$updated = $this->client()->post(
			'/subscriptions/' . rawurlencode($subId),
			$gatewayConfig,
			[
				'items' => [
					[
						'id' => $itemId,
						'price' => $priceId,
					],
				],
				'proration_behavior' => $prorationBehavior,
			],
			$this->resolveIdempotencyKey('')
		);

		return $this->formatSubscriptionResult($updated, $priceId);
	}

	/**
	 * Update active seat/unit quantity on a Stripe subscription (`GET` + `POST /subscriptions/{id}`).
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function updateSubscriptionQuantity(string $subscriptionExternalId, int $quantity, array $gatewayConfig): array
	{
		$subId = $this->assertValidStripeId($subscriptionExternalId, 'Subscription');
		if ($quantity < 1) {
			throw new WireException('Stripe subscription quantity must be at least 1.');
		}

		$existing = $this->client()->get('/subscriptions/' . rawurlencode($subId), $gatewayConfig);
		$itemId = trim((string) ($existing['items']['data'][0]['id'] ?? ''));
		if ($itemId === '') {
			throw new WireException("Stripe subscription '{$subId}' has no active subscription item to update.");
		}

		$prorationBehavior = array_key_exists('_prorate', $gatewayConfig) && !$gatewayConfig['_prorate']
			? 'none'
			: 'create_prorations';

		$updated = $this->client()->post(
			'/subscriptions/' . rawurlencode($subId),
			$gatewayConfig,
			[
				'items' => [
					[
						'id' => $itemId,
						'quantity' => $quantity,
					],
				],
				'proration_behavior' => $prorationBehavior,
			],
			$this->resolveIdempotencyKey('')
		);

		return $this->formatSubscriptionResult($updated);
	}

	/**
	 * Report metered subscription usage to Stripe Billing Meter Events (`POST /v1/billing/meter_events`).
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @param array<string, mixed> $context
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function reportUsage(
		string $subscriptionExternalId,
		string $meterKey,
		int $quantity,
		string $idempotencyKey,
		array $gatewayConfig,
		array $context = [],
	): array {
		$subId = $this->assertValidStripeId($subscriptionExternalId, 'Subscription');
		$cleanMeter = trim($meterKey);
		if ($cleanMeter === '') {
			throw new WireException('Stripe reportUsage requires a non-empty meterKey.');
		}
		if ($quantity <= 0) {
			throw new WireException('Stripe reportUsage requires a positive usage quantity.');
		}

		$customerId = $this->scalarString($context['external_customer_id'] ?? null);
		if ($customerId === '') {
			$sub = $this->client()->get('/subscriptions/' . rawurlencode($subId), $gatewayConfig);
			$customerId = $this->extractStripeObjectId($sub['customer'] ?? null);
		}
		if ($customerId === '') {
			throw new WireException("Unable to resolve Stripe customer ID for subscription '{$subId}'.");
		}
		$customerId = $this->assertValidStripeId($customerId, 'Customer');

		$cleanIdemp = trim($idempotencyKey) !== '' ? trim($idempotencyKey) : ('usage_' . bin2hex(random_bytes(8)));
		$timestamp = isset($context['timestamp']) && is_int($context['timestamp']) && $context['timestamp'] > 0
			? $context['timestamp']
			: time();

		$resp = $this->client()->post(
			'/billing/meter_events',
			$gatewayConfig,
			[
				'event_name' => $cleanMeter,
				'identifier' => $cleanIdemp,
				'timestamp' => $timestamp,
				'payload' => [
					'stripe_customer_id' => $customerId,
					'value' => (string) $quantity,
				],
			],
			$this->resolveIdempotencyKey($idempotencyKey)
		);

		return [
			'identifier' => trim((string) ($resp['identifier'] ?? $cleanIdemp)),
			'eventName' => $cleanMeter,
			'quantity' => $quantity,
			'customerId' => $customerId,
			'raw' => $resp,
		];
	}

	/**
	 * Create a Stripe Connect connected account (`POST /v1/accounts`).
	 *
	 * @param array<string, mixed> $payload
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function createSubMerchantAccount(array $payload, array $gatewayConfig): array
	{
		$rawType = strtolower(trim((string) ($payload['type'] ?? 'express')));
		$accountType = in_array($rawType, ['express', 'standard', 'custom'], true) ? $rawType : 'express';
		$country = strtoupper(trim((string) ($payload['country'] ?? 'US')));
		if (preg_match('/^[A-Z]{2}$/', $country) !== 1) {
			$country = 'US';
		}

		$params = [
			'type' => $accountType,
			'country' => $country,
		];

		$email = trim((string) ($payload['email'] ?? ''));
		if ($email !== '') {
			$params['email'] = $email;
		}
		$businessType = strtolower(trim((string) ($payload['business_type'] ?? '')));
		if (in_array($businessType, ['individual', 'company', 'non_profit', 'government_entity'], true)) {
			$params['business_type'] = $businessType;
		}

		if (isset($payload['capabilities']) && is_array($payload['capabilities']) && $payload['capabilities'] !== []) {
			$params['capabilities'] = $payload['capabilities'];
		} elseif ($accountType !== 'standard') {
			$params['capabilities'] = [
				'card_payments' => ['requested' => true],
				'transfers' => ['requested' => true],
			];
		}

		if (isset($payload['metadata']) && is_array($payload['metadata']) && $payload['metadata'] !== []) {
			$cleanMeta = $this->normalizeMetadata($payload['metadata']);
			if ($cleanMeta !== []) {
				$params['metadata'] = $cleanMeta;
			}
		}

		$acct = $this->client()->post(
			'/accounts',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey((string) ($payload['idempotency_key'] ?? ''))
		);

		$acctId = trim((string) ($acct['id'] ?? ''));
		if ($acctId === '') {
			throw new WireException('Stripe Connect account creation response did not contain an account id.');
		}

		return [
			'accountId' => $acctId,
			'status' => !empty($acct['charges_enabled']) ? 'active' : 'pending_onboarding',
			'chargesEnabled' => !empty($acct['charges_enabled']),
			'payoutsEnabled' => !empty($acct['payouts_enabled']),
			'raw' => $acct,
		];
	}

	/**
	 * Transfer settled funds to a Stripe Connect connected account (`POST /v1/transfers`).
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @param array<string, mixed> $metadata
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function createTransfer(
		string $destinationAccountId,
		Money $amount,
		string $sourceTransactionRef,
		array $gatewayConfig,
		array $metadata = [],
	): array {
		$dest = $this->assertValidStripeId($destinationAccountId, 'Connected Account');
		if ($amount->amountMinor <= 0) {
			throw new WireException('Stripe transfer amount must be strictly positive.');
		}

		$params = [
			'amount' => $this->toStripeMinorAmount($amount),
			'currency' => strtolower($amount->currency),
			'destination' => $dest,
		];

		$cleanSource = trim($sourceTransactionRef);
		if ($cleanSource !== '') {
			if (str_starts_with($cleanSource, 'ch_') || str_starts_with($cleanSource, 'py_')) {
				$params['source_transaction'] = $this->assertValidStripeId($cleanSource, 'Source Transaction');
			} elseif (str_starts_with($cleanSource, 'pi_')) {
				$cleanPi = $this->assertValidStripeId($cleanSource, 'PaymentIntent');
				try {
					$piObj = $this->client()->get('/payment_intents/' . rawurlencode($cleanPi), $gatewayConfig);
					$latestCh = $this->extractStripeObjectId($piObj['latest_charge'] ?? null);
					if ($latestCh !== '' && (str_starts_with($latestCh, 'ch_') || str_starts_with($latestCh, 'py_'))) {
						$params['source_transaction'] = $latestCh;
					} else {
						$params['transfer_group'] = substr($cleanPi, 0, 100);
					}
				} catch (\Throwable) {
					$params['transfer_group'] = substr($cleanPi, 0, 100);
				}
			} else {
				$params['transfer_group'] = substr($cleanSource, 0, 100);
			}
		}

		if (isset($metadata['transfer_group']) && is_string($metadata['transfer_group']) && trim($metadata['transfer_group']) !== '') {
			$params['transfer_group'] = substr(trim($metadata['transfer_group']), 0, 100);
		}
		if (isset($metadata['description']) && is_string($metadata['description']) && trim($metadata['description']) !== '') {
			$params['description'] = substr(trim($metadata['description']), 0, 500);
		}
		$transferMeta = $this->normalizeMetadata(array_diff_key($metadata, ['transfer_group' => true, 'description' => true, 'idempotency_key' => true]));
		if ($transferMeta !== []) {
			$params['metadata'] = $transferMeta;
		}

		$resp = $this->client()->post(
			'/transfers',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey((string) ($metadata['idempotency_key'] ?? ''))
		);

		$transferId = trim((string) ($resp['id'] ?? ''));
		if ($transferId === '') {
			throw new WireException('Stripe transfer response did not contain a transfer id.');
		}

		return [
			'transferId' => $transferId,
			'destination' => $dest,
			'amountMinor' => $amount->amountMinor,
			'currency' => $amount->currency,
			'status' => 'created',
			'raw' => $resp,
		];
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function pauseSubscription(string $subscriptionExternalId, array $gatewayConfig): array
	{
		$subId = $this->assertValidStripeId($subscriptionExternalId, 'Subscription');

		$updated = $this->client()->post(
			'/subscriptions/' . rawurlencode($subId),
			$gatewayConfig,
			[
				'pause_collection' => [
					'behavior' => 'void',
				],
			],
			$this->resolveIdempotencyKey('')
		);

		$formatted = $this->formatSubscriptionResult($updated);
		$formatted['status'] = 'paused';

		return $formatted;
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function resumeSubscription(string $subscriptionExternalId, array $gatewayConfig): array
	{
		$subId = $this->assertValidStripeId($subscriptionExternalId, 'Subscription');

		$updated = $this->client()->post(
			'/subscriptions/' . rawurlencode($subId),
			$gatewayConfig,
			[
				'pause_collection' => '',
			],
			$this->resolveIdempotencyKey('')
		);

		return $this->formatSubscriptionResult($updated);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function cancelSubscription(string $subscriptionExternalId, bool $immediately, array $gatewayConfig): array
	{
		$subId = $this->assertValidStripeId($subscriptionExternalId, 'Subscription');

		if ($immediately) {
			$canceled = $this->client()->delete('/subscriptions/' . rawurlencode($subId), $gatewayConfig);
			$formatted = $this->formatSubscriptionResult($canceled);
			$formatted['status'] = 'canceled';

			return $formatted;
		}

		$updated = $this->client()->post(
			'/subscriptions/' . rawurlencode($subId),
			$gatewayConfig,
			[
				'cancel_at_period_end' => true,
			],
			$this->resolveIdempotencyKey('')
		);

		$formatted = $this->formatSubscriptionResult($updated);
		if ($formatted['status'] !== 'canceled') {
			$formatted['status'] = 'canceling';
		}

		return $formatted;
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function reactivateSubscription(string $subscriptionExternalId, array $gatewayConfig): array
	{
		$subId = $this->assertValidStripeId($subscriptionExternalId, 'Subscription');

		$updated = $this->client()->post(
			'/subscriptions/' . rawurlencode($subId),
			$gatewayConfig,
			[
				'cancel_at_period_end' => false,
			],
			$this->resolveIdempotencyKey('')
		);

		return $this->formatSubscriptionResult($updated);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function customerPortalUrl(string $customerExternalId, string $returnUrl, array $gatewayConfig): string
	{
		$customerId = $this->assertValidStripeId($customerExternalId, 'Customer');

		$params = ['customer' => $customerId];
		$cleanReturn = $this->normalizeAbsoluteStripeUrl($returnUrl);
		if ($cleanReturn !== '') {
			$params['return_url'] = $cleanReturn;
		}

		$session = $this->client()->post(
			'/billing_portal/sessions',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey('')
		);

		$portalUrl = trim((string) ($session['url'] ?? ''));
		if ($portalUrl === '') {
			throw new WireException('Stripe Billing Portal session response did not contain a portal URL.');
		}

		return $portalUrl;
	}

	/**
	 * @param array<string, string> $headers
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	public function verifyAndParseWebhook(string $rawBody, array $headers, array $gatewayConfig): WebhookEvent
	{
		if (strlen($rawBody) > self::MAX_WEBHOOK_BODY_BYTES) {
			throw new WireException('Stripe webhook payload exceeds maximum allowed byte size.');
		}

		$rawSecret = $gatewayConfig['webhook_secret'] ?? '';
		/** @var string|list<string> $secret */
		$secret = is_array($rawSecret)
			? array_values(array_filter(array_map(static fn($s): string => trim((string) $s), $rawSecret), static fn(string $s): bool => $s !== ''))
			: trim((string) $rawSecret);
		$rawTolerance = $gatewayConfig['webhook_tolerance_seconds'] ?? null;
		$tolerance = ($rawTolerance === null || $rawTolerance === '' || (int) $rawTolerance <= 0)
			? 300
			: (int) $rawTolerance;

		$normalizedHeaders = [];
		foreach ($headers as $k => $v) {
			$normalizedHeaders[strtolower(trim((string) $k))] = trim((string) $v);
		}
		$sigHeader = $normalizedHeaders['stripe-signature'] ?? '';

		$this->verifier()->verify($rawBody, $sigHeader, $secret, $tolerance);

		try {
			$decoded = json_decode($rawBody, true, 64, JSON_THROW_ON_ERROR);
		} catch (\JsonException $e) {
			throw new WireException('Malformed Stripe webhook JSON payload: ' . $e->getMessage(), 0, $e);
		}

		if (!is_array($decoded)) {
			throw new WireException('Stripe webhook JSON payload must decode to an object.');
		}

		$eventId = trim((string) ($decoded['id'] ?? ''));
		$eventType = trim((string) ($decoded['type'] ?? ''));
		if ($eventId === '' || $eventType === '') {
			throw new WireException('Stripe webhook payload requires non-empty event id and type.');
		}

		/** @var array<string, mixed> $dataBlock */
		$dataBlock = is_array($decoded['data'] ?? null) ? $decoded['data'] : [];
		/** @var array<string, mixed> $obj */
		$obj = is_array($dataBlock['object'] ?? null) ? $dataBlock['object'] : [];
		$txHash = $this->extractWebhookTxHash($obj);

		if (str_starts_with($eventType, 'customer.subscription.')) {
			return $this->parseSubscriptionWebhook($eventId, $eventType, $txHash, $obj, $decoded);
		}

		if (str_starts_with($eventType, 'invoice.')) {
			return $this->parseInvoiceWebhook($eventId, $eventType, $txHash, $obj, $decoded);
		}

		if (str_starts_with($eventType, 'checkout.session.')) {
			return $this->parseCheckoutSessionWebhook($eventId, $eventType, $txHash, $obj, $decoded);
		}

		if (str_starts_with($eventType, 'charge.dispute.')) {
			return $this->parseDisputeWebhook($eventId, $eventType, $txHash, $obj, $decoded);
		}

		if ($eventType === 'charge.refund.updated' || str_starts_with($eventType, 'refund.')) {
			return $this->parseRefundUpdateWebhook($eventId, $eventType, $txHash, $obj, $decoded);
		}

		if ($eventType === 'charge.refunded' || str_starts_with($eventType, 'charge.')) {
			return $this->parseChargeWebhook($eventId, $eventType, $txHash, $obj, $decoded);
		}

		return $this->parsePaymentIntentWebhook($eventId, $eventType, $txHash, $obj, $decoded);
	}

	/**
	 * Convert a `Money` instance into Stripe's expected integer minor units.
	 */
	public function toStripeMinorAmount(Money $money): int
	{
		$stripeScale = $this->stripeMinorUnits($money->currency);
		$scaled = $this->scaleMinorUnits($money->amountMinor, $money->minorUnits, $stripeScale);
		if ($stripeScale === 3) {
			$remainder = $scaled % 10;
			if ($remainder !== 0) {
				$scaled += $remainder >= 5
					? (10 - $remainder)
					: ($remainder <= -5 ? (-10 - $remainder) : -$remainder);
			}
		}

		return $scaled;
	}

	/**
	 * Convert a Stripe integer minor amount back into a `Currency` `Money` instance.
	 */
	public function fromStripeMinorAmount(int $stripeAmount, string $currency): Money
	{
		$normCurrency = Money::normalizeCurrencyCode($currency);
		$wireScale = Money::zero($normCurrency)->minorUnits;
		$stripeScale = $this->stripeMinorUnits($normCurrency);
		$wireMinor = $this->scaleMinorUnits($stripeAmount, $stripeScale, $wireScale);

		return Money::fromMinor($wireMinor, $normCurrency, $wireScale);
	}

	private function client(): StripeHttpClient
	{
		return new StripeHttpClient($this->http());
	}

	private function verifier(): StripeSignatureVerifier
	{
		return $this->signatureVerifier ?? new StripeSignatureVerifier();
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function executeIntent(
		PaymentIntentRequest $request,
		array $gatewayConfig,
		string $captureMethod,
	): TransactionOutcome {
		$checkoutMode = strtolower(trim((string) ($request->metadata['checkout_mode'] ?? '')));
		if ($checkoutMode === 'hosted') {
			return $this->createHostedCheckoutSession($request, $gatewayConfig, $captureMethod);
		}

		if ($request->amount->amountMinor === 0) {
			return $this->createZeroAmountSetupIntent($request, $gatewayConfig);
		}

		return $this->createPaymentIntent($request, $gatewayConfig, $captureMethod);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function createPaymentIntent(
		PaymentIntentRequest $request,
		array $gatewayConfig,
		string $captureMethod,
	): TransactionOutcome {
		$paymentMethod = $this->resolvePaymentMethodToken($request);
		$customerId = $this->resolveRequestCustomerId($request);
		$confirmFlag = $request->metadata['confirm'] ?? null;
		$confirmRequested = $confirmFlag === false
			? false
			: ($paymentMethod !== '' || $confirmFlag === true || $confirmFlag === '1' || $confirmFlag === 1);

		$params = [
			'amount' => $this->toStripeMinorAmount($request->amount),
			'currency' => strtolower($request->amount->currency),
			'capture_method' => $captureMethod,
			'expand' => ['latest_charge.balance_transaction'],
		];

		$this->applyIntentCommonParams($params, $request, $paymentMethod, $customerId, $confirmRequested);

		if (trim($request->description) !== '') {
			$params['description'] = trim($request->description);
		}
		if (trim($request->customerEmail) !== '') {
			$params['receipt_email'] = trim($request->customerEmail);
		}

		$setupUsage = trim((string) ($request->metadata['setup_future_usage'] ?? ''));
		if (in_array($setupUsage, ['on_session', 'off_session'], true)) {
			$params['setup_future_usage'] = $setupUsage;
		}

		$this->applyMarketplaceSplitParams($params, $request);

		$pi = $this->client()->post(
			'/payment_intents',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey($request->idempotencyKey)
		);

		return $this->mapPaymentIntentOutcome($pi, $gatewayConfig, $confirmRequested, $request->amount->currency);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function createZeroAmountSetupIntent(
		PaymentIntentRequest $request,
		array $gatewayConfig,
	): TransactionOutcome {
		$paymentMethod = $this->resolvePaymentMethodToken($request);
		$customerId = $this->resolveRequestCustomerId($request);
		$confirmRequested = $paymentMethod !== '' && ($request->metadata['confirm'] ?? true) !== false;

		$params = ['usage' => 'off_session'];
		$this->applyIntentCommonParams($params, $request, $paymentMethod, $customerId, $confirmRequested);

		$seti = $this->client()->post(
			'/setup_intents',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey($request->idempotencyKey)
		);

		return $this->mapSetupIntentOutcome($seti, $gatewayConfig, $confirmRequested, $request->amount->currency);
	}

	/**
	 * Apply shared payment method, customer, confirmation, and metadata fields for PaymentIntent/SetupIntent payloads.
	 *
	 * @param array<string, mixed> $params
	 */
	private function applyIntentCommonParams(
		array &$params,
		PaymentIntentRequest $request,
		string $paymentMethod,
		string $customerId,
		bool $confirmRequested,
	): void {
		$cleanReturnUrl = $this->normalizeAbsoluteStripeUrl($request->returnUrl);
		$pmTypes = $request->metadata['payment_method_types'] ?? null;
		if (is_array($pmTypes) && $pmTypes !== []) {
			$params['payment_method_types'] = array_values(array_map('strval', $pmTypes));
		} elseif ($confirmRequested && $cleanReturnUrl === '') {
			$params['automatic_payment_methods'] = [
				'enabled' => true,
				'allow_redirects' => 'never',
			];
		} else {
			$params['automatic_payment_methods'] = ['enabled' => true];
		}

		if ($paymentMethod !== '') {
			$params['payment_method'] = $paymentMethod;
		}
		if ($customerId !== '') {
			$params['customer'] = $customerId;
		}
		if ($confirmRequested) {
			$params['confirm'] = true;
			if ($cleanReturnUrl !== '') {
				$params['return_url'] = $cleanReturnUrl;
			}
		}

		$metadata = $this->buildIntentMetadata($request);
		if ($metadata !== []) {
			$params['metadata'] = $metadata;
		}
	}

	/**
	 * Apply Stripe Connect destination-charge (`transfer_data` + `application_fee_amount`)
	 * or multi-vendor `transfer_group` parameters when marketplace splits are present.
	 *
	 * @param array<string, mixed> $target
	 * @throws WireException
	 */
	private function applyMarketplaceSplitParams(array &$target, PaymentIntentRequest $request): void
	{
		if ($request->splits === []) {
			return;
		}

		if ($request->platformFeeMinor < 0 || ($request->platformFeeMinor > 0 && $request->platformFeeMinor >= $request->amount->amountMinor)) {
			throw new WireException('Stripe platformFeeMinor must be non-negative and less than transaction amount.');
		}

		$validSplits = [];
		$splitSum = 0;
		foreach ($request->splits as $split) {
			$dest = trim((string) ($split['destination'] ?? ($split['destinationAccountId'] ?? '')));
			if ($dest !== '') {
				$amt = (int) ($split['amountMinor'] ?? 0);
				if ($amt < 0) {
					throw new WireException('Stripe split amountMinor cannot be negative.');
				}
				$splitSum += $amt;
				$validSplits[] = [
					'destination' => $dest,
					'amountMinor' => $amt,
				];
			}
		}

		if ($validSplits === []) {
			return;
		}

		if ($splitSum > $request->amount->amountMinor) {
			throw new WireException('Sum of Stripe marketplace split amounts cannot exceed total transaction amount.');
		}

		if (count($validSplits) === 1) {
			$dest = $this->assertValidStripeId($validSplits[0]['destination'], 'Connected Account');
			$target['transfer_data'] = ['destination' => $dest];
			if ($request->platformFeeMinor > 0) {
				$target['application_fee_amount'] = $this->toStripeMinorAmount(
					Money::fromMinor($request->platformFeeMinor, $request->amount->currency, $request->amount->minorUnits)
				);
			} elseif ($validSplits[0]['amountMinor'] > 0 && $validSplits[0]['amountMinor'] < $request->amount->amountMinor) {
				$target['transfer_data']['amount'] = $this->toStripeMinorAmount(
					Money::fromMinor($validSplits[0]['amountMinor'], $request->amount->currency, $request->amount->minorUnits)
				);
			}

			return;
		}

		$rawGroup = trim((string) (
			$request->metadata['transfer_group']
				?? ($request->payableReference !== ''
					? $request->payableReference
					: 'grp_' . substr(hash('sha256', $request->idempotencyKey . '|' . $request->payableId), 0, 16))
		));
		if ($rawGroup !== '') {
			$target['transfer_group'] = substr($rawGroup, 0, 100);
		}
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function createHostedCheckoutSession(
		PaymentIntentRequest $request,
		array $gatewayConfig,
		string $captureMethod,
	): TransactionOutcome {
		$successUrl = $this->normalizeAbsoluteStripeUrl((string) ($request->metadata['success_url'] ?? $request->returnUrl));
		if ($successUrl === '') {
			throw new WireException('Stripe Hosted Checkout requires returnUrl or metadata.success_url.');
		}
		$rawCancel = trim((string) (
			$request->cancelUrl !== ''
				? $request->cancelUrl
				: ($request->metadata['cancel_url'] ?? '')
		));
		if ($rawCancel !== '') {
			$cancelUrl = $this->normalizeAbsoluteStripeUrl($rawCancel);
			if ($cancelUrl === '') {
				throw new WireException('Stripe Hosted Checkout cancelUrl must be a valid http(s) URL or root-relative path.');
			}
		} else {
			$sep = str_contains($successUrl, '?') ? '&' : '?';
			$cancelUrl = $successUrl . $sep . 'canceled=1';
		}

		$isZeroAmount = $request->amount->amountMinor === 0;
		$mode = $isZeroAmount ? 'setup' : 'payment';
		$customerId = $this->resolveRequestCustomerId($request);
		$metadata = $this->buildIntentMetadata($request);

		$params = [
			'mode' => $mode,
			'success_url' => $successUrl,
			'cancel_url' => $cancelUrl,
		];

		$clientRef = $request->payableReference !== '' ? $request->payableReference : $request->payableId;
		if ($clientRef !== '') {
			$params['client_reference_id'] = $clientRef;
		}

		if ($customerId !== '') {
			$params['customer'] = $customerId;
		} elseif (trim($request->customerEmail) !== '') {
			$params['customer_email'] = trim($request->customerEmail);
		}

		if ($metadata !== []) {
			$params['metadata'] = $metadata;
		}

		if ($mode === 'payment') {
			$customLines = $request->metadata['line_items'] ?? null;
			if (is_array($customLines) && $customLines !== []) {
				$params['line_items'] = $customLines;
			} else {
				$productName = trim($request->description) !== ''
					? trim($request->description)
					: ($clientRef !== '' ? $clientRef : 'Payment');
				$params['line_items'] = [
					[
						'price_data' => [
							'currency' => strtolower($request->amount->currency),
							'unit_amount' => $this->toStripeMinorAmount($request->amount),
							'product_data' => [
								'name' => $productName,
							],
						],
						'quantity' => 1,
					],
				];
			}

			$piData = ['capture_method' => $captureMethod];
			if ($metadata !== []) {
				$piData['metadata'] = $metadata;
			}
			if (trim($request->description) !== '') {
				$piData['description'] = trim($request->description);
			}
			$this->applyMarketplaceSplitParams($piData, $request);
			$params['payment_intent_data'] = $piData;
			if (!empty($request->metadata['invoice_creation'])) {
				$params['invoice_creation'] = ['enabled' => true];
			}
			if ($request->discountCode !== '') {
				$cleanDiscount = trim($request->discountCode);
				if (str_starts_with($cleanDiscount, 'promo_')) {
					$params['discounts'] = [['promotion_code' => $cleanDiscount]];
				} else {
					$params['discounts'] = [['coupon' => $cleanDiscount]];
				}
			} elseif (!empty($request->metadata['allow_promotion_codes'])) {
				$params['allow_promotion_codes'] = true;
			}
			if ($request->taxId !== '' || !empty($request->metadata['tax_id_collection'])) {
				$params['tax_id_collection'] = ['enabled' => true];
			}
			if (is_array($request->metadata['payment_method_types'] ?? null) && $request->metadata['payment_method_types'] !== []) {
				$pmTypes = array_values(array_filter(
					array_map(static fn (mixed $v): string => is_string($v) ? trim($v) : '', $request->metadata['payment_method_types']),
					static fn (string $v): bool => $v !== '',
				));
				if ($pmTypes !== []) {
					$params['payment_method_types'] = $pmTypes;
				}
			}
		}

		$session = $this->client()->post(
			'/checkout/sessions',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey($request->idempotencyKey)
		);

		$sessionId = trim((string) ($session['id'] ?? ''));
		$checkoutUrl = trim((string) ($session['url'] ?? ''));
		if ($sessionId === '' || $checkoutUrl === '') {
			throw new WireException('Stripe Checkout Session response did not contain id and redirect url.');
		}

		return new TransactionOutcome(
			status: TransactionStatus::Redirect,
			externalReference: $sessionId,
			message: 'Redirecting to Stripe Hosted Checkout.',
			redirectUrl: $checkoutUrl,
			redirectMethod: 'GET',
			redirectData: [
				'overlay' => false,
				'sessionId' => $sessionId,
				'checkoutUrl' => $checkoutUrl,
				'publishableKey' => trim((string) ($gatewayConfig['publishable_key'] ?? '')),
			],
			rawResponse: $session,
		);
	}

	/**
	 * @param array<string, mixed> $pi
	 * @param array<string, mixed> $gatewayConfig
	 */
	private function mapPaymentIntentOutcome(
		array $pi,
		array $gatewayConfig,
		bool $treatUnconfirmedAsFailure,
		string $fallbackCurrency,
		bool $allowRequiresCaptureAsSuccess = true,
	): TransactionOutcome {
		$piId = trim((string) ($pi['id'] ?? ''));
		$rawStatus = strtolower(trim((string) ($pi['status'] ?? '')));
		$currency = $this->resolveCurrencyCode($pi['currency'] ?? null, $fallbackCurrency);
		$clientSecret = trim((string) ($pi['client_secret'] ?? ''));
		$pubKey = trim((string) ($gatewayConfig['publishable_key'] ?? ''));

		if ($rawStatus === 'succeeded') {
			$received = isset($pi['amount_received']) && (int) $pi['amount_received'] > 0
				? (int) $pi['amount_received']
				: (int) ($pi['amount'] ?? 0);
			$settled = $currency !== '' ? $this->fromStripeMinorAmount($received, $currency) : null;
			$latestCharge = is_array($pi['latest_charge'] ?? null) ? $pi['latest_charge'] : [];
			[$feeMinor, $netMinor] = $latestCharge !== []
				? $this->extractBalanceTransactionFees($latestCharge, $currency)
				: [0, 0];

			return new TransactionOutcome(
				status: TransactionStatus::Success,
				externalReference: $piId,
				message: 'Stripe payment succeeded.',
				settledAmount: $settled,
				rawResponse: $pi,
				feeMinor: $feeMinor,
				netMinor: $netMinor,
			);
		}

		if ($rawStatus === 'requires_capture') {
			if (!$allowRequiresCaptureAsSuccess) {
				return new TransactionOutcome(
					status: $treatUnconfirmedAsFailure ? TransactionStatus::Failed : TransactionStatus::Pending,
					externalReference: $piId,
					message: 'Stripe payment has not been captured yet (requires_capture).',
					rawResponse: $pi,
				);
			}

			return new TransactionOutcome(
				status: TransactionStatus::Success,
				externalReference: $piId,
				message: 'Stripe payment authorized (requires capture).',
				rawResponse: $pi,
			);
		}

		if ($rawStatus === 'requires_action' || $rawStatus === 'requires_source_action') {
			$nextAction = is_array($pi['next_action'] ?? null) ? $pi['next_action'] : [];
			$redirectUrl = trim((string) ($nextAction['redirect_to_url']['url'] ?? ''));

			return new TransactionOutcome(
				status: TransactionStatus::Redirect,
				externalReference: $piId,
				message: 'Customer action required to authenticate payment.',
				redirectUrl: $redirectUrl,
				redirectMethod: 'GET',
				redirectData: [
					'overlay' => $redirectUrl === '',
					'paymentIntentId' => $piId,
					'clientSecret' => $clientSecret,
					'publishableKey' => $pubKey,
					'nextAction' => $nextAction,
				],
				rawResponse: $pi,
			);
		}

		if ($rawStatus === 'processing') {
			return new TransactionOutcome(
				status: TransactionStatus::Processing,
				externalReference: $piId,
				message: 'Stripe payment is processing.',
				rawResponse: $pi,
			);
		}

		if ($rawStatus === 'canceled') {
			return new TransactionOutcome(
				status: TransactionStatus::Canceled,
				externalReference: $piId,
				message: 'Stripe payment was canceled.',
				rawResponse: $pi,
			);
		}

		if ($treatUnconfirmedAsFailure) {
			return new TransactionOutcome(
				status: TransactionStatus::Failed,
				externalReference: $piId,
				message: $this->extractPaymentErrorMessage($pi, 'Stripe payment could not be completed.'),
				rawResponse: $pi,
			);
		}

		return new TransactionOutcome(
			status: TransactionStatus::Pending,
			externalReference: $piId,
			message: 'Awaiting Stripe client payment confirmation.',
			redirectData: [
				'overlay' => true,
				'paymentIntentId' => $piId,
				'clientSecret' => $clientSecret,
				'publishableKey' => $pubKey,
			],
			rawResponse: $pi,
		);
	}

	/**
	 * @param array<string, mixed> $seti
	 * @param array<string, mixed> $gatewayConfig
	 */
	private function mapSetupIntentOutcome(
		array $seti,
		array $gatewayConfig,
		bool $treatUnconfirmedAsFailure,
		string $currency,
	): TransactionOutcome {
		$setiId = trim((string) ($seti['id'] ?? ''));
		$rawStatus = strtolower(trim((string) ($seti['status'] ?? '')));
		$clientSecret = trim((string) ($seti['client_secret'] ?? ''));
		$pubKey = trim((string) ($gatewayConfig['publishable_key'] ?? ''));

		if ($rawStatus === 'succeeded') {
			$pmToken = is_string($seti['payment_method'] ?? null) ? trim($seti['payment_method']) : null;

			return new TransactionOutcome(
				status: TransactionStatus::Success,
				externalReference: $setiId,
				message: 'Stripe zero-amount setup succeeded.',
				settledAmount: Money::zero($currency),
				paymentSourceToken: $pmToken !== '' ? $pmToken : null,
				rawResponse: $seti,
			);
		}

		if ($rawStatus === 'requires_action') {
			$nextAction = is_array($seti['next_action'] ?? null) ? $seti['next_action'] : [];
			$redirectUrl = trim((string) ($nextAction['redirect_to_url']['url'] ?? ''));

			return new TransactionOutcome(
				status: TransactionStatus::Redirect,
				externalReference: $setiId,
				message: 'Customer authentication required for Stripe SetupIntent.',
				redirectUrl: $redirectUrl,
				redirectMethod: 'GET',
				redirectData: [
					'overlay' => $redirectUrl === '',
					'setupIntentId' => $setiId,
					'clientSecret' => $clientSecret,
					'publishableKey' => $pubKey,
					'nextAction' => $nextAction,
				],
				rawResponse: $seti,
			);
		}

		if ($rawStatus === 'processing') {
			return new TransactionOutcome(
				status: TransactionStatus::Processing,
				externalReference: $setiId,
				message: 'Stripe SetupIntent is processing.',
				rawResponse: $seti,
			);
		}

		if ($rawStatus === 'canceled') {
			return new TransactionOutcome(
				status: TransactionStatus::Canceled,
				externalReference: $setiId,
				message: 'Stripe SetupIntent was canceled.',
				rawResponse: $seti,
			);
		}

		if ($treatUnconfirmedAsFailure) {
			return new TransactionOutcome(
				status: TransactionStatus::Failed,
				externalReference: $setiId,
				message: $this->extractSetupErrorMessage($seti, 'Stripe SetupIntent could not be completed.'),
				rawResponse: $seti,
			);
		}

		return new TransactionOutcome(
			status: TransactionStatus::Pending,
			externalReference: $setiId,
			message: 'Awaiting Stripe SetupIntent client confirmation.',
			redirectData: [
				'overlay' => true,
				'setupIntentId' => $setiId,
				'clientSecret' => $clientSecret,
				'publishableKey' => $pubKey,
			],
			rawResponse: $seti,
		);
	}

	/**
	 * @param array<string, mixed> $pi
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function verifyPaymentIntentReturn(
		array $pi,
		string $expectedPiId,
		TransactionRecord $tx,
		array $gatewayConfig,
		bool $requireTxHashMatch = false,
	): TransactionOutcome {
		$skipHashCheck = !$requireTxHashMatch && in_array($tx->type, [TransactionType::Capture, TransactionType::Void], true);
		$this->assertRetrievedObjectMatchesTransaction($pi, $expectedPiId, $tx, $requireTxHashMatch, $skipHashCheck);
		$rawStatus = strtolower(trim((string) ($pi['status'] ?? '')));
		$treatUnconfirmedAsFailure = empty($gatewayConfig['_reconcile']);
		if ($tx->type === TransactionType::Void) {
			$voidStatus = match ($rawStatus) {
				'canceled' => TransactionStatus::Success,
				'processing' => TransactionStatus::Processing,
				'succeeded' => TransactionStatus::Failed,
				default => $treatUnconfirmedAsFailure ? TransactionStatus::Failed : TransactionStatus::Pending,
			};

			return new TransactionOutcome(
				status: $voidStatus,
				externalReference: (string) ($pi['id'] ?? $expectedPiId),
				message: match ($voidStatus) {
					TransactionStatus::Success => 'Stripe authorization voided.',
					TransactionStatus::Processing => 'Stripe authorization void is processing.',
					TransactionStatus::Pending => "Stripe authorization is not voided yet (status: {$rawStatus}).",
					default => "Stripe authorization could not be voided (status: {$rawStatus}).",
				},
				rawResponse: $pi,
			);
		}
		$allowRequiresCaptureAsSuccess = $tx->type === TransactionType::Authorize;
		$outcome = $this->mapPaymentIntentOutcome(
			$pi,
			$gatewayConfig,
			$treatUnconfirmedAsFailure,
			$tx->paymentAmount->currency,
			$allowRequiresCaptureAsSuccess
		);
		if ($outcome->status === TransactionStatus::Success && $tx->paymentAmount->amountMinor > 0) {
			$this->assertStripeAmountAndCurrencyMatch(
				$pi,
				$tx,
				$rawStatus === 'succeeded' ? 'payment_intent_succeeded' : 'payment_intent_auth'
			);
		}

		return $outcome;
	}

	/**
	 * @param array<string, mixed> $seti
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function verifySetupIntentReturn(
		array $seti,
		string $expectedSetiId,
		TransactionRecord $tx,
		array $gatewayConfig,
		bool $requireTxHashMatch = false,
	): TransactionOutcome {
		$this->assertRetrievedObjectMatchesTransaction($seti, $expectedSetiId, $tx, $requireTxHashMatch);
		if ($tx->paymentAmount->amountMinor > 0) {
			throw new WireException('Stripe SetupIntent cannot complete a non-zero payment transaction.');
		}

		return $this->mapSetupIntentOutcome($seti, $gatewayConfig, empty($gatewayConfig['_reconcile']), $tx->paymentAmount->currency);
	}

	/**
	 * @param array<string, mixed> $session
	 * @param array<string, mixed> $requestData
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function mapCheckoutSessionReturn(
		array $session,
		string $sessionId,
		array $requestData,
		TransactionRecord $tx,
		array $gatewayConfig,
		bool $requireTxHashMatch = false,
	): TransactionOutcome {
		$this->assertRetrievedObjectMatchesTransaction($session, $sessionId, $tx, $requireTxHashMatch);

		$sessionStatus = strtolower(trim((string) ($session['status'] ?? '')));
		$paymentStatus = strtolower(trim((string) ($session['payment_status'] ?? '')));
		$currency = $this->resolveCurrencyCode($session['currency'] ?? null, $tx->paymentAmount->currency);

		$taxStripe = (int) ($session['total_details']['amount_tax'] ?? 0);
		$taxMinor = $taxStripe > 0 && $currency !== ''
			? $this->fromStripeMinorToWireMinor($taxStripe, $currency)
			: 0;

		$invoiceNumber = '';
		$invoicePdfUrl = '';
		if (is_array($session['invoice'] ?? null)) {
			$invoiceNumber = trim((string) ($session['invoice']['number'] ?? ''));
			$invoicePdfUrl = trim((string) ($session['invoice']['invoice_pdf'] ?? ''));
		}

		$expandedPi = is_array($session['payment_intent'] ?? null) ? $session['payment_intent'] : null;
		$piId = $expandedPi !== null
			? trim((string) ($expandedPi['id'] ?? ''))
			: (is_string($session['payment_intent'] ?? null) ? trim($session['payment_intent']) : '');

		$reqPiId = $this->scalarString($requestData['payment_intent'] ?? null);
		if ($reqPiId !== '' && $piId !== '' && $reqPiId !== $piId) {
			throw new WireException('Return payment_intent does not match retrieved checkout session.');
		}

		$enrichedRaw = $session;
		$enrichedRaw['checkout_session_id'] = $sessionId;
		if ($piId !== '') {
			$enrichedRaw['payment_intent'] = $piId;
		}

		$isCanceledQuery = !empty($requestData['canceled']) || !empty($requestData['cancelled']);
		if ($sessionStatus === 'expired' || ($sessionStatus === 'open' && $isCanceledQuery)) {
			return new TransactionOutcome(
				status: TransactionStatus::Canceled,
				externalReference: $piId !== '' ? $piId : $sessionId,
				message: 'Stripe Checkout Session expired or was canceled.',
				rawResponse: $enrichedRaw,
			);
		}

		if ($expandedPi !== null) {
			$expectedExpandedPiId = $piId !== '' ? $piId : trim((string) ($expandedPi['id'] ?? ''));
			$this->assertRetrievedObjectMatchesTransaction($expandedPi, $expectedExpandedPiId, $tx);

			$treatUnconfirmedAsFailure = empty($gatewayConfig['_reconcile']) && $sessionStatus !== 'open';
			$outcome = $this->mapPaymentIntentOutcome(
				$expandedPi,
				$gatewayConfig,
				$treatUnconfirmedAsFailure,
				$currency,
				$tx->type === TransactionType::Authorize
			);
			if ($outcome->status === TransactionStatus::Success && $tx->paymentAmount->amountMinor > 0) {
				$rawPiStatus = strtolower(trim((string) ($expandedPi['status'] ?? '')));
				$discountStripe = (int) ($session['total_details']['amount_discount'] ?? 0);
				$this->assertStripeAmountAndCurrencyMatch(
					$expandedPi,
					$tx,
					$rawPiStatus === 'succeeded' ? 'payment_intent_succeeded' : 'payment_intent_auth',
					$discountStripe
				);
			}

			return new TransactionOutcome(
				status: $outcome->status,
				externalReference: $piId !== '' ? $piId : $sessionId,
				message: $outcome->message,
				redirectUrl: $outcome->redirectUrl,
				redirectMethod: $outcome->redirectMethod,
				redirectData: $outcome->redirectData,
				settledAmount: $outcome->settledAmount,
				taxMinor: $taxMinor,
				invoiceNumber: $invoiceNumber,
				invoicePdfUrl: $invoicePdfUrl,
				rawResponse: array_merge($enrichedRaw, ['payment_intent_object' => $expandedPi]),
				feeMinor: $outcome->feeMinor,
				netMinor: $outcome->netMinor,
			);
		}

		if ($sessionStatus === 'complete' && in_array($paymentStatus, ['paid', 'no_payment_required'], true)) {
			if ($tx->paymentAmount->amountMinor > 0) {
				$sessionMode = strtolower(trim((string) ($session['mode'] ?? '')));
				if ($sessionMode === 'setup') {
					throw new WireException('Stripe Checkout Session in setup mode cannot complete a non-zero payment transaction.');
				}
				$discountStripe = (int) ($session['total_details']['amount_discount'] ?? 0);
				$this->assertStripeAmountAndCurrencyMatch($session, $tx, 'checkout_session', $discountStripe);
			}

			$amountTotalStripe = isset($session['amount_total']) && is_numeric($session['amount_total'])
				? (int) $session['amount_total']
				: null;
			$settled = $amountTotalStripe !== null && $currency !== ''
				? $this->fromStripeMinorAmount($amountTotalStripe, $currency)
				: $tx->paymentAmount;

			return new TransactionOutcome(
				status: TransactionStatus::Success,
				externalReference: $piId !== '' ? $piId : $sessionId,
				message: 'Stripe Checkout Session completed.',
				settledAmount: $settled,
				taxMinor: $taxMinor,
				invoiceNumber: $invoiceNumber,
				invoicePdfUrl: $invoicePdfUrl,
				rawResponse: $enrichedRaw,
			);
		}

		return new TransactionOutcome(
			status: TransactionStatus::Pending,
			externalReference: $piId !== '' ? $piId : $sessionId,
			message: 'Stripe Checkout Session awaiting payment settlement.',
			taxMinor: $taxMinor,
			rawResponse: $enrichedRaw,
		);
	}

	/**
	 * @param array<string, mixed> $payload
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function resolveOrCreateCustomer(
		array $payload,
		array $gatewayConfig,
		bool $requireCustomer = false,
	): string {
		$explicit = trim((string) (
			$payload['stripe_customer_id']
			?? $payload['external_customer_id']
			?? $payload['customer_id']
			?? $payload['customer']
			?? ''
		));
		if ($explicit !== '') {
			return $explicit;
		}

		$email = trim((string) ($payload['customer_email'] ?? ($payload['email'] ?? '')));
		if ($email !== '') {
			$found = $this->client()->get(
				'/customers',
				$gatewayConfig,
				['email' => $email, 'limit' => 1]
			);
			$firstId = trim((string) ($found['data'][0]['id'] ?? ''));
			if ($firstId !== '') {
				return $firstId;
			}

			return $this->createStripeCustomer($payload, $gatewayConfig);
		}

		$name = trim((string) ($payload['customer_name'] ?? ($payload['name'] ?? '')));
		if ($name !== '' || $requireCustomer) {
			return $this->createStripeCustomer($payload, $gatewayConfig);
		}

		return '';
	}

	/**
	 * @param array<string, mixed> $payload
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function createStripeCustomer(array $payload, array $gatewayConfig): string
	{
		$params = [];
		$email = trim((string) ($payload['customer_email'] ?? ($payload['email'] ?? '')));
		$name = trim((string) ($payload['customer_name'] ?? ($payload['name'] ?? '')));

		if ($email !== '') {
			$params['email'] = $email;
		}
		if ($name !== '') {
			$params['name'] = $name;
		}

		$meta = [];
		if (isset($payload['contact_id']) && is_string($payload['contact_id']) && trim($payload['contact_id']) !== '') {
			$meta['contact_id'] = trim($payload['contact_id']);
		}
		if (isset($payload['user_id']) && is_numeric($payload['user_id']) && (int) $payload['user_id'] > 0) {
			$meta['user_id'] = (string) ((int) $payload['user_id']);
		}
		if ($meta !== []) {
			$params['metadata'] = $meta;
		}

		$customer = $this->client()->post(
			'/customers',
			$gatewayConfig,
			$params,
			$this->resolveIdempotencyKey('')
		);

		$id = trim((string) ($customer['id'] ?? ''));
		if ($id === '') {
			throw new WireException('Stripe failed to return a Customer ID.');
		}

		return $id;
	}

	/**
	 * @param array<string, mixed> $sub
	 * @return array<string, mixed>
	 */
	private function formatSubscriptionResult(array $sub, string $fallbackPlanRef = ''): array
	{
		$rawStatus = strtolower(trim((string) ($sub['status'] ?? '')));
		$paused = !empty($sub['pause_collection']);
		$status = $paused && $rawStatus !== 'canceled' ? 'paused' : $rawStatus;

		$planRef = trim((string) ($sub['items']['data'][0]['price']['id'] ?? ($sub['plan']['id'] ?? $fallbackPlanRef)));
		$periodStart = $sub['current_period_start'] ?? ($sub['items']['data'][0]['current_period_start'] ?? null);
		$periodEnd = $sub['current_period_end'] ?? ($sub['items']['data'][0]['current_period_end'] ?? null);

		$latestInvoice = $sub['latest_invoice'] ?? null;
		$extInvoiceId = is_string($latestInvoice)
			? trim($latestInvoice)
			: (is_array($latestInvoice) ? trim((string) ($latestInvoice['id'] ?? '')) : '');
		$invoiceNumber = is_array($latestInvoice) ? trim((string) ($latestInvoice['number'] ?? '')) : '';
		$lastInvoiceUrl = is_array($latestInvoice)
			? trim((string) ($latestInvoice['invoice_pdf'] ?? ($latestInvoice['hosted_invoice_url'] ?? '')))
			: '';

		$result = [
			'subscriptionId' => (string) ($sub['id'] ?? ''),
			'customerId' => $this->extractStripeObjectId($sub['customer'] ?? null),
			'status' => $status,
			'planRef' => $planRef,
			'currentPeriodStart' => $this->formatTimestamp($periodStart),
			'currentPeriodEnd' => $this->formatTimestamp($periodEnd),
			'trialEndsAt' => $this->formatTimestamp($sub['trial_end'] ?? null),
			'cancelAtPeriodEnd' => !empty($sub['cancel_at_period_end']),
			'raw' => $sub,
		];
		if ($extInvoiceId !== '') {
			$result['external_invoice_id'] = $extInvoiceId;
		}
		if ($invoiceNumber !== '') {
			$result['invoice_number'] = $invoiceNumber;
		}
		if ($lastInvoiceUrl !== '') {
			$result['last_invoice_url'] = $lastInvoiceUrl;
		}

		return $result;
	}

	/**
	 * @param array<string, mixed> $obj
	 * @param array<string, mixed> $decoded
	 */
	private function parsePaymentIntentWebhook(
		string $eventId,
		string $eventType,
		?string $txHash,
		array $obj,
		array $decoded,
	): WebhookEvent {
		$piId = trim((string) ($obj['id'] ?? ''));
		$rawStatus = strtolower(trim((string) ($obj['status'] ?? '')));

		$mappedStatus = match ($eventType) {
			'payment_intent.succeeded', 'payment_intent.amount_capturable_updated', 'setup_intent.succeeded' => TransactionStatus::Success,
			'payment_intent.payment_failed', 'setup_intent.setup_failed' => TransactionStatus::Failed,
			'payment_intent.canceled', 'setup_intent.canceled' => TransactionStatus::Canceled,
			'payment_intent.processing', 'setup_intent.processing' => TransactionStatus::Processing,
			'payment_intent.requires_action', 'setup_intent.requires_action' => TransactionStatus::Redirect,
			default => WebhookEvent::inferTransactionStatus($eventType, $rawStatus === 'requires_capture' ? 'succeeded' : $rawStatus),
		};

		$msg = str_starts_with($eventType, 'setup_intent.')
			? $this->extractSetupErrorMessage($obj, $this->extractPaymentErrorMessage($obj, ''))
			: $this->extractPaymentErrorMessage($obj, '');
		if ($msg === '' && isset($obj['cancellation_reason']) && is_string($obj['cancellation_reason'])) {
			$msg = trim($obj['cancellation_reason']);
		}

		return new WebhookEvent(
			externalEventId: $eventId,
			eventType: $eventType,
			transactionExternalReference: $piId !== '' ? $piId : null,
			transactionHash: $txHash,
			newStatus: $mappedStatus,
			message: $msg,
			payload: $decoded,
		);
	}

	/**
	 * Parse `charge.refund.updated` and `refund.*` webhooks without overwriting parent PaymentIntent status or fees.
	 *
	 * @param array<string, mixed> $obj
	 * @param array<string, mixed> $decoded
	 */
	private function parseRefundUpdateWebhook(
		string $eventId,
		string $eventType,
		?string $txHash,
		array $obj,
		array $decoded,
	): WebhookEvent {
		$piId = is_string($obj['payment_intent'] ?? null) ? trim($obj['payment_intent']) : '';
		$chargeId = is_string($obj['charge'] ?? null) ? trim($obj['charge']) : '';
		$refundId = trim((string) ($obj['id'] ?? ''));
		$extRef = $piId !== '' ? $piId : ($chargeId !== '' ? $chargeId : ($refundId !== '' ? $refundId : null));
		$refundStatus = strtolower(trim((string) ($obj['status'] ?? '')));
		$failureReason = trim((string) ($obj['failure_reason'] ?? ''));
		$currency = $this->resolveCurrencyCode($obj['currency'] ?? null);
		$amtStripe = isset($obj['amount']) && is_numeric($obj['amount']) ? max(0, (int) $obj['amount']) : 0;
		$refundMinor = $currency !== '' && $amtStripe > 0
			? $this->fromStripeMinorToWireMinor($amtStripe, $currency)
			: $amtStripe;
		$refundReason = trim((string) ($obj['reason'] ?? ''));

		$msg = $failureReason !== ''
			? "Stripe refund {$refundId} status {$refundStatus}: {$failureReason}"
			: "Stripe refund {$refundId} updated ({$refundStatus}).";

		if (in_array($refundStatus, ['failed', 'canceled', 'cancelled'], true)) {
			return new WebhookEvent(
				externalEventId: $eventId,
				eventType: $eventType,
				transactionExternalReference: $refundId !== '' ? $refundId : null,
				transactionHash: null,
				newStatus: $refundStatus === 'failed' ? TransactionStatus::Failed : TransactionStatus::Canceled,
				message: $msg,
				payload: $decoded,
				refund: null,
			);
		}

		return new WebhookEvent(
			externalEventId: $eventId,
			eventType: $eventType,
			transactionExternalReference: $extRef,
			transactionHash: $txHash,
			newStatus: null,
			message: $msg,
			payload: $decoded,
			refund: $refundStatus === 'succeeded' && $refundMinor > 0 ? [
				'externalRefundId' => $refundId !== '' ? $refundId : $eventId,
				'parentTransactionExternalReference' => $piId !== '' ? $piId : $chargeId,
				'amountMinor' => $refundMinor,
				'currency' => $currency,
				'reason' => $refundReason !== '' ? $refundReason : 'Stripe refund',
				'status' => 'succeeded',
				'isCumulative' => false,
			] : null,
		);
	}

	/**
	 * @param array<string, mixed> $obj
	 * @param array<string, mixed> $decoded
	 */
	private function parseChargeWebhook(
		string $eventId,
		string $eventType,
		?string $txHash,
		array $obj,
		array $decoded,
	): WebhookEvent {
		$piId = is_string($obj['payment_intent'] ?? null) ? trim($obj['payment_intent']) : '';
		$chargeId = trim((string) ($obj['id'] ?? ''));
		$extRef = $piId !== '' ? $piId : ($chargeId !== '' ? $chargeId : null);

		if ($eventType === 'charge.refunded') {
			$refundedAmt = (int) ($obj['amount_refunded'] ?? 0);
			$totalAmt = (int) ($obj['amount'] ?? 0);
			$currency = $this->resolveCurrencyCode($obj['currency'] ?? null);

			$latestRefund = is_array($obj['refunds']['data'][0] ?? null) ? $obj['refunds']['data'][0] : null;
			$extRefundId = is_array($latestRefund) && is_string($latestRefund['id'] ?? null) && trim($latestRefund['id']) !== ''
				? trim($latestRefund['id'])
				: ($chargeId !== '' ? "{$chargeId}:refund:{$refundedAmt}" : $eventId);
			$refundAmtStripe = is_array($latestRefund) && isset($latestRefund['amount']) && is_numeric($latestRefund['amount'])
				? max(0, (int) $latestRefund['amount'])
				: max(0, $refundedAmt);
			$refundMinor = $currency !== '' && $refundAmtStripe > 0
				? $this->fromStripeMinorToWireMinor($refundAmtStripe, $currency)
				: $refundAmtStripe;
			$refundReason = is_array($latestRefund) ? trim((string) ($latestRefund['reason'] ?? '')) : '';

			return new WebhookEvent(
				externalEventId: $eventId,
				eventType: $eventType,
				transactionExternalReference: $extRef,
				transactionHash: $txHash,
				newStatus: null,
				message: "Stripe charge refunded ({$refundedAmt}/{$totalAmt} {$currency}).",
				payload: $decoded,
				refund: $refundMinor > 0 ? [
					'externalRefundId' => $extRefundId,
					'amountMinor' => $refundMinor,
					'currency' => $currency,
					'reason' => $refundReason !== '' ? $refundReason : 'Stripe refund',
					'status' => 'succeeded',
					'isCumulative' => $latestRefund === null,
				] : null,
			);
		}

		$rawStatus = strtolower(trim((string) ($obj['status'] ?? '')));
		$mappedStatus = match ($eventType) {
			'charge.succeeded' => TransactionStatus::Success,
			'charge.failed' => TransactionStatus::Failed,
			default => WebhookEvent::inferTransactionStatus($eventType, $rawStatus),
		};

		[$feeMinor, $netMinor] = $this->extractBalanceTransactionFees($obj, $this->resolveCurrencyCode($obj['currency'] ?? null));

		return new WebhookEvent(
			externalEventId: $eventId,
			eventType: $eventType,
			transactionExternalReference: $extRef,
			transactionHash: $txHash,
			newStatus: $mappedStatus,
			message: trim((string) ($obj['failure_message'] ?? '')),
			payload: $decoded,
			feeMinor: $feeMinor,
			netMinor: $netMinor,
		);
	}

	/**
	 * Parse `charge.dispute.*` webhooks (`created`, `updated`, `closed`, `funds_withdrawn`, `funds_reinstated`).
	 *
	 * @param array<string, mixed> $obj
	 * @param array<string, mixed> $decoded
	 */
	private function parseDisputeWebhook(
		string $eventId,
		string $eventType,
		?string $txHash,
		array $obj,
		array $decoded,
	): WebhookEvent {
		$disputeId = trim((string) ($obj['id'] ?? ''));
		$piId = is_string($obj['payment_intent'] ?? null) ? trim($obj['payment_intent']) : '';
		$chargeId = is_string($obj['charge'] ?? null) ? trim($obj['charge']) : '';
		$extRef = $piId !== '' ? $piId : ($chargeId !== '' ? $chargeId : null);

		$currency = $this->resolveCurrencyCode($obj['currency'] ?? null);
		$amtStripe = max(0, (int) ($obj['amount'] ?? 0));
		$amountMinor = $currency !== '' && $amtStripe > 0
			? $this->fromStripeMinorToWireMinor($amtStripe, $currency)
			: $amtStripe;
		$rawStatus = strtolower(trim((string) ($obj['status'] ?? '')));
		$reason = trim((string) ($obj['reason'] ?? ''));

		$action = match ($eventType) {
			'charge.dispute.created', 'charge.dispute.funds_withdrawn' => 'opened',
			'charge.dispute.funds_reinstated' => 'won',
			'charge.dispute.closed' => match ($rawStatus) {
				'won', 'warning_closed' => 'won',
				'lost' => 'lost',
				default => 'closed',
			},
			default => 'updated',
		};

		return new WebhookEvent(
			externalEventId: $eventId,
			eventType: $eventType,
			transactionExternalReference: $extRef,
			transactionHash: $txHash,
			newStatus: null,
			message: $reason !== '' ? "Stripe dispute {$action}: {$reason}" : "Stripe dispute {$action}.",
			payload: $decoded,
			dispute: [
				'externalDisputeId' => $disputeId !== '' ? $disputeId : $eventId,
				'action' => $action,
				'amountMinor' => $amountMinor,
				'currency' => $currency,
				'reason' => $reason,
				'status' => $rawStatus,
			],
		);
	}

	/**
	 * Extract Stripe gateway fee & net settlement minor units when `balance_transaction` is expanded.
	 *
	 * @param array<string, mixed> $chargeOrObj
	 * @return array{0: int, 1: int}
	 */
	private function extractBalanceTransactionFees(array $chargeOrObj, string $fallbackCurrency = ''): array
	{
		$bt = is_array($chargeOrObj['balance_transaction'] ?? null) ? $chargeOrObj['balance_transaction'] : null;
		if ($bt === null) {
			return [0, 0];
		}

		$btCurrency = $this->resolveCurrencyCode($bt['currency'] ?? null, $fallbackCurrency);
		$normFallback = strtoupper(trim($fallbackCurrency));
		if ($btCurrency !== '' && $normFallback !== '' && strtoupper($btCurrency) !== $normFallback) {
			// Balance transaction settled in a different payout currency; do not mix into payment_currency ledger fields.
			return [0, 0];
		}
		$rawFee = isset($bt['fee']) && is_numeric($bt['fee']) ? max(0, (int) $bt['fee']) : 0;
		$rawNet = isset($bt['net']) && is_numeric($bt['net']) ? (int) $bt['net'] : 0;
		if ($btCurrency === '') {
			return [$rawFee, $rawNet];
		}

		$feeMinor = $rawFee > 0 ? $this->fromStripeMinorToWireMinor($rawFee, $btCurrency) : 0;
		$netMinor = $rawNet !== 0
			? $this->fromStripeMinorToWireMinor($rawNet, $btCurrency)
			: 0;

		return [$feeMinor, $netMinor];
	}

	/**
	 * @param array<string, mixed> $obj
	 * @param array<string, mixed> $decoded
	 */
	private function parseCheckoutSessionWebhook(
		string $eventId,
		string $eventType,
		?string $txHash,
		array $obj,
		array $decoded,
	): WebhookEvent {
		$sessionId = trim((string) ($obj['id'] ?? ''));
		$piId = is_string($obj['payment_intent'] ?? null) ? trim($obj['payment_intent']) : '';
		$extRef = $sessionId !== '' ? $sessionId : ($piId !== '' ? $piId : null);

		$paymentStatus = strtolower(trim((string) ($obj['payment_status'] ?? '')));
		$mappedStatus = match ($eventType) {
			'checkout.session.completed' => in_array($paymentStatus, ['paid', 'no_payment_required'], true)
				? TransactionStatus::Success
				: TransactionStatus::Processing,
			'checkout.session.async_payment_succeeded' => TransactionStatus::Success,
			'checkout.session.async_payment_failed' => TransactionStatus::Failed,
			'checkout.session.expired' => TransactionStatus::Canceled,
			default => WebhookEvent::inferTransactionStatus($eventType, $paymentStatus),
		};

		$currency = $this->resolveCurrencyCode($obj['currency'] ?? null);
		$taxStripe = (int) ($obj['total_details']['amount_tax'] ?? 0);
		$taxMinor = $taxStripe > 0 && $currency !== ''
			? $this->fromStripeMinorToWireMinor($taxStripe, $currency)
			: 0;

		$customerId = is_string($obj['customer'] ?? null) ? trim($obj['customer']) : '';
		$settlementMeta = [];
		if ($piId !== '') {
			$settlementMeta['external_reference'] = $piId;
			$settlementMeta['payment_intent'] = $piId;
		}
		if ($customerId !== '') {
			$settlementMeta['customer_id'] = $customerId;
		}
		if ($settlementMeta !== []) {
			$decoded['_settlement_meta'] = $settlementMeta;
		}

		return new WebhookEvent(
			externalEventId: $eventId,
			eventType: $eventType,
			transactionExternalReference: $extRef,
			transactionHash: $txHash,
			newStatus: $mappedStatus,
			taxMinor: $taxMinor,
			message: $mappedStatus === TransactionStatus::Canceled ? 'Stripe Checkout Session expired.' : '',
			payload: $decoded,
		);
	}

	/**
	 * @param array<string, mixed> $obj
	 * @param array<string, mixed> $decoded
	 */
	private function parseSubscriptionWebhook(
		string $eventId,
		string $eventType,
		?string $txHash,
		array $obj,
		array $decoded,
	): WebhookEvent {
		$subId = trim((string) ($obj['id'] ?? ''));
		$customerId = is_string($obj['customer'] ?? null) ? trim($obj['customer']) : '';
		$rawStatus = strtolower(trim((string) ($obj['status'] ?? '')));

		$eventKind = substr($eventType, strlen('customer.subscription.'));
		$status = match (true) {
			$eventKind === 'deleted' || $rawStatus === 'canceled' => 'canceled',
			$eventKind === 'paused' || !empty($obj['pause_collection']) || $rawStatus === 'paused' => 'paused',
			default => $rawStatus !== '' ? $rawStatus : 'active',
		};

		$firstItem = is_array($obj['items']['data'][0] ?? null) ? $obj['items']['data'][0] : [];
		$priceObj = is_array($firstItem['price'] ?? null) ? $firstItem['price'] : [];
		$planRef = trim((string) ($priceObj['id'] ?? ($obj['plan']['id'] ?? '')));

		$currency = $this->resolveCurrencyCode($obj['currency'] ?? null, (string) ($priceObj['currency'] ?? ''));
		$unitAmountStripe = (int) ($priceObj['unit_amount'] ?? ($obj['plan']['amount'] ?? 0));
		$amountMinor = $unitAmountStripe > 0 && $currency !== ''
			? $this->fromStripeMinorToWireMinor($unitAmountStripe, $currency)
			: 0;

		$latestInvoice = $obj['latest_invoice'] ?? null;
		$invoiceId = is_string($latestInvoice) ? trim($latestInvoice) : (is_array($latestInvoice) ? trim((string) ($latestInvoice['id'] ?? '')) : '');
		$invoiceNumber = is_array($latestInvoice) ? trim((string) ($latestInvoice['number'] ?? '')) : '';
		$invoicePdfUrl = is_array($latestInvoice) ? trim((string) ($latestInvoice['invoice_pdf'] ?? '')) : '';

		$periodStart = $obj['current_period_start'] ?? ($firstItem['current_period_start'] ?? null);
		$periodEnd = $obj['current_period_end'] ?? ($firstItem['current_period_end'] ?? null);

		$decoded['_subscription'] = [
			'external_subscription_id' => $subId,
			'external_customer_id' => $customerId,
			'status' => $status,
			'plan_ref' => $planRef,
			'current_period_start' => $this->formatTimestamp($periodStart),
			'current_period_end' => $this->formatTimestamp($periodEnd),
			'trial_ends_at' => $this->formatTimestamp($obj['trial_end'] ?? null),
			'cancel_at_period_end' => !empty($obj['cancel_at_period_end']),
			'invoice_id' => $invoiceId,
			'invoice_number' => $invoiceNumber,
			'invoice_pdf_url' => $invoicePdfUrl,
			'amount_minor' => $amountMinor,
			'tax_minor' => 0,
			'currency' => $currency,
			'event_kind' => $eventKind,
		];

		return new WebhookEvent(
			externalEventId: $eventId,
			eventType: $eventType,
			transactionExternalReference: $subId !== '' ? $subId : null,
			transactionHash: $txHash,
			newStatus: null,
			invoiceNumber: $invoiceNumber,
			invoicePdfUrl: $invoicePdfUrl,
			payload: $decoded,
		);
	}

	/**
	 * @param array<string, mixed> $obj
	 * @param array<string, mixed> $decoded
	 */
	private function parseInvoiceWebhook(
		string $eventId,
		string $eventType,
		?string $txHash,
		array $obj,
		array $decoded,
	): WebhookEvent {
		$invoiceId = trim((string) ($obj['id'] ?? ''));
		$invoiceNumber = trim((string) ($obj['number'] ?? ''));
		$invoicePdfUrl = trim((string) ($obj['invoice_pdf'] ?? ($obj['hosted_invoice_url'] ?? '')));
		$currency = $this->resolveCurrencyCode($obj['currency'] ?? null);

		$amountPaid = (int) ($obj['amount_paid'] ?? 0);
		$amountDue = (int) ($obj['amount_due'] ?? 0);
		$total = (int) ($obj['total'] ?? 0);
		$rawAmount = $amountPaid > 0 ? $amountPaid : ($amountDue > 0 ? $amountDue : $total);
		$amountMinor = $rawAmount > 0 && $currency !== ''
			? $this->fromStripeMinorToWireMinor($rawAmount, $currency)
			: 0;

		$rawTax = $this->extractInvoiceTaxStripeAmount($obj);
		$taxMinor = $rawTax > 0 && $currency !== ''
			? $this->fromStripeMinorToWireMinor($rawTax, $currency)
			: 0;

		$subId = $this->extractStripeObjectId($obj['subscription'] ?? null);
		if ($subId === '') {
			$subId = $this->extractStripeObjectId($obj['parent']['subscription_details']['subscription'] ?? null);
		}
		if ($subId === '') {
			$subId = $this->extractStripeObjectId($obj['lines']['data'][0]['subscription'] ?? null);
		}
		$customerId = $this->extractStripeObjectId($obj['customer'] ?? null);
		$firstLine = is_array($obj['lines']['data'][0] ?? null) ? $obj['lines']['data'][0] : [];
		$planRef = trim((string) (
			$firstLine['price']['id']
			?? ($firstLine['pricing']['price_details']['price'] ?? '')
		));
		$periodStart = $firstLine['period']['start'] ?? ($obj['period_start'] ?? null);
		$periodEnd = $firstLine['period']['end'] ?? ($obj['period_end'] ?? null);

		$eventKind = match ($eventType) {
			'invoice.paid', 'invoice.payment_succeeded' => 'invoice_paid',
			'invoice.payment_failed' => 'invoice_payment_failed',
			'invoice.finalized' => 'invoice_finalized',
			'invoice.voided' => 'invoice_voided',
			default => 'invoice_' . str_replace('.', '_', substr($eventType, strlen('invoice.'))),
		};

		$subStatus = match ($eventType) {
			'invoice.paid', 'invoice.payment_succeeded' => 'active',
			'invoice.payment_failed', 'invoice.marked_uncollectible' => 'past_due',
			'invoice.voided' => '',
			default => '',
		};

		$decoded['_subscription'] = [
			'external_subscription_id' => $subId,
			'external_customer_id' => $customerId,
			'status' => $subStatus,
			'plan_ref' => $planRef,
			'current_period_start' => $this->formatTimestamp($periodStart),
			'current_period_end' => $this->formatTimestamp($periodEnd),
			'trial_ends_at' => null,
			'cancel_at_period_end' => null,
			'invoice_id' => $invoiceId,
			'invoice_number' => $invoiceNumber,
			'invoice_pdf_url' => $invoicePdfUrl,
			'amount_minor' => $amountMinor,
			'tax_minor' => $taxMinor,
			'currency' => $currency,
			'event_kind' => $eventKind,
		];

		$piId = is_string($obj['payment_intent'] ?? null) ? trim($obj['payment_intent']) : '';
		$mappedTxStatus = match ($eventType) {
			'invoice.paid', 'invoice.payment_succeeded' => TransactionStatus::Success,
			'invoice.payment_failed' => TransactionStatus::Failed,
			'invoice.voided' => TransactionStatus::Canceled,
			default => null,
		};

		return new WebhookEvent(
			externalEventId: $eventId,
			eventType: $eventType,
			transactionExternalReference: $piId !== '' ? $piId : ($invoiceId !== '' ? $invoiceId : null),
			transactionHash: $txHash,
			newStatus: $mappedTxStatus,
			taxMinor: $taxMinor,
			invoiceNumber: $invoiceNumber,
			invoicePdfUrl: $invoicePdfUrl,
			message: $mappedTxStatus === TransactionStatus::Failed ? 'Stripe invoice payment failed.' : '',
			payload: $decoded,
		);
	}

	private function stripeMinorUnits(string $currency): int
	{
		$upper = strtoupper(trim($currency));
		if (isset(self::STRIPE_ZERO_DECIMAL_CURRENCIES[$upper])) {
			return 0;
		}
		if (isset(self::STRIPE_THREE_DECIMAL_CURRENCIES[$upper])) {
			return 3;
		}

		return 2;
	}

	private function fromStripeMinorToWireMinor(int $stripeAmount, string $currency): int
	{
		$norm = Money::normalizeCurrencyCode($currency);
		$wireScale = Money::zero($norm)->minorUnits;
		$stripeScale = $this->stripeMinorUnits($norm);

		return $this->scaleMinorUnits($stripeAmount, $stripeScale, $wireScale);
	}

	private function scaleMinorUnits(int $amount, int $fromScale, int $toScale): int
	{
		if ($amount === 0 || $fromScale === $toScale) {
			return $amount;
		}

		$isNeg = $amount < 0;
		$absDigits = DecimalMath::asNumericString($isNeg ? substr((string) $amount, 1) : (string) $amount);
		if ($toScale > $fromScale) {
			$scaled = DecimalMath::scaleByPow10($absDigits, $toScale - $fromScale);
		} else {
			$scaled = DecimalMath::roundBigIntDivision($absDigits, DecimalMath::pow10($fromScale - $toScale));
		}

		if ($scaled === '0') {
			return 0;
		}

		return DecimalMath::toSafeInt(DecimalMath::asNumericString(($isNeg ? '-' : '') . $scaled));
	}

	private function resolvePaymentMethodToken(PaymentIntentRequest $request): string
	{
		$candidates = [
			$request->paymentSourceToken,
			$request->cardData['payment_method'] ?? null,
			$request->metadata['payment_method'] ?? null,
		];
		foreach ($candidates as $candidate) {
			if (is_string($candidate) && trim($candidate) !== '') {
				return trim($candidate);
			}
		}

		return '';
	}

	private function resolveRequestCustomerId(PaymentIntentRequest $request): string
	{
		$sourceMeta = is_array($request->metadata['_payment_source_meta'] ?? null)
			? $request->metadata['_payment_source_meta']
			: [];
		$candidates = [
			$request->metadata['stripe_customer_id'] ?? null,
			$request->metadata['customer_id'] ?? null,
			$sourceMeta['stripe_customer_id'] ?? null,
			$sourceMeta['external_customer_id'] ?? null,
			$sourceMeta['customer_id'] ?? null,
			$request->cardData['customer'] ?? null,
		];
		foreach ($candidates as $candidate) {
			if (is_string($candidate) && trim($candidate) !== '') {
				return trim($candidate);
			}
		}

		return '';
	}

	private function normalizeAbsoluteStripeUrl(string $rawUrl): string
	{
		$clean = trim($rawUrl);
		if ($clean === '' || preg_match('/[\x00-\x1F\x7F]/', $clean) === 1) {
			return '';
		}
		if (preg_match('/^https?:\/\/[^\/\s]/i', $clean) === 1) {
			return $clean;
		}
		if (str_starts_with($clean, '/') && !str_starts_with($clean, '//')) {
			$httpRoot = '';
			try {
				$pw = $this->wire();
				if ($pw !== null) {
					$httpRoot = rtrim((string) $pw->config->urls->httpRoot, '/');
				}
			} catch (\Throwable) {
				$httpRoot = '';
			}
			if ($httpRoot !== '' && preg_match('/^https?:\/\//i', $httpRoot) === 1) {
				return $httpRoot . $clean;
			}
		}

		return '';
	}

	private function scalarString(mixed $value): string
	{
		return is_scalar($value) ? trim((string) $value) : '';
	}

	private function extractStripeObjectId(mixed $value): string
	{
		if (is_string($value)) {
			return trim($value);
		}
		if (is_array($value) && is_string($value['id'] ?? null)) {
			return trim($value['id']);
		}

		return '';
	}

	private function resolvePaymentIntentId(TransactionRecord $tx): string
	{
		$extRef = trim($tx->externalReference);
		if (str_starts_with($extRef, 'pi_')) {
			return $extRef;
		}

		$respPi = $tx->responseData['payment_intent'] ?? null;
		if (is_string($respPi) && trim($respPi) !== '') {
			return trim($respPi);
		}
		if (is_array($respPi) && is_string($respPi['id'] ?? null) && trim($respPi['id']) !== '') {
			return trim($respPi['id']);
		}

		return $extRef;
	}

	/**
	 * Resolve the PaymentIntent ID for a transaction, looking up Hosted Checkout Sessions (`cs_*`) on demand.
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function resolvePaymentIntentIdOrLookup(TransactionRecord $tx, array $gatewayConfig): string
	{
		$ref = $this->resolvePaymentIntentId($tx);
		if (!str_starts_with($ref, 'cs_')) {
			return $ref;
		}

		$sessionId = $this->assertValidStripeId($ref, 'Checkout Session');
		$session = $this->client()->get('/checkout/sessions/' . rawurlencode($sessionId), $gatewayConfig);
		$pi = $session['payment_intent'] ?? null;
		$piId = is_string($pi)
			? trim($pi)
			: (is_array($pi) && is_string($pi['id'] ?? null) ? trim($pi['id']) : '');
		if ($piId === '' || !str_starts_with($piId, 'pi_')) {
			throw new WireException('Stripe Checkout Session does not have an associated PaymentIntent.');
		}

		return $piId;
	}

	private function resolveIdempotencyKey(string $explicit): string
	{
		$clean = trim($explicit);
		if ($clean !== '') {
			return $clean;
		}

		$bytes = random_bytes(16);
		$bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
		$bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

		return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
	}

	/**
	 * Validate Stripe object identifier before interpolating into REST API paths.
	 *
	 * @throws WireException
	 */
	private function assertValidStripeId(string $id, string $label): string
	{
		$clean = trim($id);
		if ($clean === '' || preg_match('/^[a-zA-Z0-9_-]{3,128}$/', $clean) !== 1) {
			throw new WireException("Invalid Stripe {$label} identifier.");
		}

		return $clean;
	}

	private function resolveCurrencyCode(mixed $candidate, string $fallback = ''): string
	{
		$clean = is_string($candidate) ? strtoupper(trim($candidate)) : '';
		if (preg_match('/^[A-Z]{3}$/', $clean) === 1) {
			return $clean;
		}

		$normFallback = strtoupper(trim($fallback));

		return preg_match('/^[A-Z]{3}$/', $normFallback) === 1 ? $normFallback : '';
	}

	/**
	 * Verify retrieved Stripe object ID and optional `tx_hash` metadata match the ledger transaction.
	 *
	 * @param array<string, mixed> $obj
	 * @throws WireException
	 */
	private function assertRetrievedObjectMatchesTransaction(
		array $obj,
		string $expectedId,
		TransactionRecord $tx,
		bool $requireTxHashMatch = false,
		bool $skipHashCheck = false,
	): void {
		$objId = trim((string) ($obj['id'] ?? ''));
		if ($objId !== '' && $expectedId !== '' && $objId !== $expectedId) {
			throw new WireException('Retrieved Stripe object ID does not match expected transaction reference.');
		}
		if ($skipHashCheck && !$requireTxHashMatch) {
			return;
		}

		$metaHash = is_string($obj['metadata']['tx_hash'] ?? null)
			? trim($obj['metadata']['tx_hash'])
			: '';
		if ($requireTxHashMatch) {
			if ($tx->hash === '' || $metaHash === '' || !hash_equals(strtolower($tx->hash), strtolower($metaHash))) {
				throw new WireException('Stripe transaction hash metadata is required and must match.');
			}

			return;
		}

		if ($metaHash !== '' && $tx->hash !== '' && !hash_equals(strtolower($tx->hash), strtolower($metaHash))) {
			throw new WireException('Stripe transaction hash metadata mismatch.');
		}
	}

	/**
	 * Verify Stripe settled currency and minor amount meet or exceed the transaction expectation.
	 *
	 * @param array<string, mixed> $obj
	 * @throws WireException
	 */
	private function assertStripeAmountAndCurrencyMatch(
		array $obj,
		TransactionRecord $tx,
		string $mode,
		int $discountStripeMinor = 0,
	): void {
		$expectedCurrency = strtoupper($tx->paymentAmount->currency);
		$objCurrency = $this->resolveCurrencyCode($obj['currency'] ?? null);
		if ($objCurrency === '' || $objCurrency !== $expectedCurrency) {
			throw new WireException("Stripe currency '{$objCurrency}' does not match expected '{$expectedCurrency}'.");
		}

		$expectedStripeMinor = $this->toStripeMinorAmount($tx->paymentAmount);
		$actualStripeMinor = match ($mode) {
			'payment_intent_succeeded' => array_key_exists('amount_received', $obj)
				? (int) $obj['amount_received']
				: (int) ($obj['amount'] ?? 0),
			'payment_intent_auth' => (int) ($obj['amount'] ?? 0),
			default => (int) ($obj['amount_total'] ?? ($obj['amount_subtotal'] ?? 0)),
		};

		if (($actualStripeMinor + max(0, $discountStripeMinor)) < $expectedStripeMinor) {
			throw new WireException('Stripe settled amount is less than expected transaction amount.');
		}
	}

	/**
	 * @return array<string, string>
	 */
	private function buildIntentMetadata(PaymentIntentRequest $request): array
	{
		$skipKeys = [
			'checkout_mode' => true,
			'confirm' => true,
			'line_items' => true,
			'payment_method' => true,
			'payment_method_types' => true,
			'setup_future_usage' => true,
			'stripe_customer_id' => true,
			'customer_id' => true,
			'success_url' => true,
			'cancel_url' => true,
		];

		$meta = $this->normalizeMetadata($request->metadata, $skipKeys);

		if ($request->payableModule !== '') {
			$meta['payable_module'] = substr($request->payableModule, 0, 500);
		}
		if ($request->payableType !== '') {
			$meta['payable_type'] = substr($request->payableType, 0, 500);
		}
		if ($request->payableId !== '') {
			$meta['payable_id'] = substr($request->payableId, 0, 500);
		}
		if ($request->payableReference !== '') {
			$meta['payable_reference'] = substr($request->payableReference, 0, 500);
		}
		if ($request->contactId !== null && $request->contactId !== '') {
			$meta['contact_id'] = substr($request->contactId, 0, 500);
		}

		if (!isset($meta['tx_hash']) && preg_match('/\/_payments\/return\/([a-f0-9]{64})(?:[?#]|$)/i', $request->returnUrl, $m) === 1) {
			$meta['tx_hash'] = strtolower($m[1]);
		}

		return $meta;
	}

	/**
	 * @param array<string|int, mixed> $raw
	 * @param array<string, true> $skipKeys
	 * @return array<string, string>
	 */
	private function normalizeMetadata(array $raw, array $skipKeys = []): array
	{
		$out = [];
		foreach ($raw as $key => $value) {
			$k = trim((string) $key);
			if ($k === '' || isset($skipKeys[$k])) {
				continue;
			}
			if (is_bool($value)) {
				$out[substr($k, 0, 40)] = $value ? 'true' : 'false';
			} elseif (is_scalar($value)) {
				$str = trim((string) $value);
				if ($str !== '') {
					$out[substr($k, 0, 40)] = substr($str, 0, 500);
				}
			}
		}

		return $out;
	}

	/**
	 * @param array<string, mixed> $obj
	 */
	private function extractWebhookTxHash(array $obj): ?string
	{
		$candidates = [
			$obj['metadata']['tx_hash'] ?? null,
			$obj['subscription_details']['metadata']['tx_hash'] ?? null,
			$obj['parent']['subscription_details']['metadata']['tx_hash'] ?? null,
		];

		foreach ($candidates as $candidate) {
			if (is_string($candidate) && trim($candidate) !== '') {
				return trim($candidate);
			}
		}

		return null;
	}

	/**
	 * @param array<string, mixed> $obj
	 */
	private function extractInvoiceTaxStripeAmount(array $obj): int
	{
		if (isset($obj['tax']) && is_numeric($obj['tax'])) {
			return max(0, (int) $obj['tax']);
		}

		$sum = 0;
		foreach (['total_tax_amounts', 'total_taxes'] as $taxListKey) {
			if (is_array($obj[$taxListKey] ?? null)) {
				foreach ($obj[$taxListKey] as $entry) {
					if (is_array($entry) && isset($entry['amount']) && is_numeric($entry['amount'])) {
						$sum += max(0, (int) $entry['amount']);
					}
				}
				if ($sum > 0) {
					return $sum;
				}
			}
		}

		return 0;
	}

	/**
	 * @param array<string, mixed> $pi
	 */
	private function extractPaymentErrorMessage(array $pi, string $fallback): string
	{
		if (is_array($pi['last_payment_error'] ?? null)) {
			$msg = trim((string) ($pi['last_payment_error']['message'] ?? ''));
			if ($msg !== '') {
				return $msg;
			}
		}

		return $fallback;
	}

	/**
	 * @param array<string, mixed> $seti
	 */
	private function extractSetupErrorMessage(array $seti, string $fallback): string
	{
		if (is_array($seti['last_setup_error'] ?? null)) {
			$msg = trim((string) ($seti['last_setup_error']['message'] ?? ''));
			if ($msg !== '') {
				return $msg;
			}
		}

		return $fallback;
	}

	private function formatTimestamp(mixed $value): ?string
	{
		if ($value === null || $value === '' || $value === 0) {
			return null;
		}
		if (is_int($value) || (is_string($value) && preg_match('/^\d+$/', $value) === 1)) {
			$ts = (int) $value;

			return $ts > 0 ? gmdate('Y-m-d\TH:i:s\Z', $ts) : null;
		}
		if (is_string($value)) {
			$trimmed = trim($value);

			return $trimmed !== '' ? $trimmed : null;
		}

		return null;
	}
}
