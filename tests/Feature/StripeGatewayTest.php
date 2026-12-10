<?php // __(file-not-translatable)

declare(strict_types=1);

require_once dirname(__DIR__) . '/bootstrap.php';

use ProcessWire\WireException;
use Totoglu\Currency\Value\Money;
use Totoglu\Payments\Contract\HttpTransportInterface;
use Totoglu\Payments\Domain\HttpResponse;
use Totoglu\Payments\Domain\PaymentIntentRequest;
use Totoglu\Payments\Domain\PaymentSourceRecord;
use Totoglu\Payments\Domain\TransactionRecord;
use Totoglu\Payments\Domain\TransactionStatus;
use Totoglu\Payments\Domain\TransactionType;
use Totoglu\Payments\Domain\WebhookStatus;
use Totoglu\Payments\Http\WireHttpTransport;
use Totoglu\PaymentsStripe\StripeGateway;
use Totoglu\PaymentsStripe\StripeSignatureVerifier;
use function ProcessWire\bootPaymentsStripeForTesting;

/**
 * Deterministic offline HTTP transport fake recording every outbound Stripe API request.
 */
final class FakeStripeHttpTransport implements HttpTransportInterface
{
	/** @var list<array{method: string, url: string, headers: array<string, string>, body: string, parsedBody: array<string|int, mixed>}> */
	public array $requests = [];

	/** @var list<HttpResponse> */
	private array $queuedResponses = [];

	/** @var ?\Closure(string, string, array<string, string>, string): HttpResponse */
	private ?\Closure $handler = null;

	public function pushJson(int $statusCode, array $payload): self
	{
		$this->queuedResponses[] = new HttpResponse(
			statusCode: $statusCode,
			headers: ['content-type' => 'application/json'],
			body: (string) json_encode($payload, JSON_UNESCAPED_SLASHES),
		);

		return $this;
	}

	/**
	 * @param callable(string, string, array<string, string>, string): HttpResponse $handler
	 */
	public function setHandler(callable $handler): self
	{
		$this->handler = \Closure::fromCallable($handler);

		return $this;
	}

	public function request(
		string $method,
		string $url,
		array $headers = [],
		string $body = '',
		int $timeoutSeconds = 15,
	): HttpResponse {
		unset($timeoutSeconds);
		$parsedBody = [];
		if ($body !== '') {
			parse_str($body, $parsedBody);
		}

		$this->requests[] = [
			'method' => $method,
			'url' => $url,
			'headers' => $headers,
			'body' => $body,
			'parsedBody' => $parsedBody,
		];

		if ($this->queuedResponses !== []) {
			return array_shift($this->queuedResponses);
		}

		if ($this->handler !== null) {
			return ($this->handler)($method, $url, $headers, $body);
		}

		return new HttpResponse(500, [], '{"error":{"message":"No fake response configured."}}');
	}
}

describe('StripeGateway offline REST v1 flows and Payments integration', function (): void {
	it('declares Stripe driver identity, capabilities, and config schema', function (): void {
		$gateway = new StripeGateway(new FakeStripeHttpTransport());

		expect($gateway->driverKey())->toBe('stripe');
		expect($gateway->driverLabel())->toBe('Stripe');

		$caps = $gateway->capabilities();
		expect($caps->isMerchantOfRecord)->toBeFalse();
		expect($caps->supportsOnsite)->toBeTrue();
		expect($caps->supportsOffsite)->toBeTrue();
		expect($caps->supportsOverlayCheckout)->toBeTrue();
		expect($caps->supportsSavedSources)->toBeTrue();
		expect($caps->supportsPartialCapture)->toBeTrue();
		expect($caps->supportsPartialRefund)->toBeTrue();
		expect($caps->supportsVoid)->toBeTrue();
		expect($caps->supportsSubscriptions)->toBeTrue();
		expect($caps->supportsCustomerPortal)->toBeTrue();
		expect($caps->supportsZeroAmount)->toBeTrue();

		$schema = $gateway->configSchema();
		$names = array_column($schema, 'name');
		expect($names)->toBe([
			'secret_key',
			'publishable_key',
			'webhook_secret',
			'capture_method',
			'webhook_tolerance_seconds',
			'api_base_url',
		]);

		$byName = [];
		foreach ($schema as $field) {
			$byName[(string) $field['name']] = $field;
		}
		expect($byName['secret_key']['type'])->toBe('secret');
		expect($byName['secret_key']['isSecret'])->toBeTrue();
		expect($byName['secret_key']['secretMasked'])->toBeTrue();
		expect($byName['webhook_secret']['type'])->toBe('secret');
		expect($byName['webhook_secret']['isSecret'])->toBeTrue();
		expect($byName['webhook_secret']['secretMasked'])->toBeTrue();
		expect($byName['webhook_tolerance_seconds']['default'])->toBe(300);
		expect($byName['api_base_url']['default'])->toBe('https://api.stripe.com/v1');
	});

	it('executes authorize, 3DS redirect, capture, refund, void, and currency scaling safely', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		$config = [
			'secret_key' => 'sk_test_fake_key_999',
			'publishable_key' => 'pk_test_fake_key_999',
		];

		// 1. Authorize manual capture returning requires_capture -> Success
		$transport->pushJson(200, [
			'id' => 'pi_auth_101',
			'status' => 'requires_capture',
			'amount' => 10000,
			'amount_received' => 0,
			'currency' => 'eur',
			'client_secret' => 'pi_auth_101_secret_abc',
		]);

		$authOutcome = $gateway->authorize(new PaymentIntentRequest(
			amount: Money::fromMinor(10000, 'EUR'),
			gatewayHandle: 'stripe',
			payableModule: 'Shop',
			payableType: 'order',
			payableId: '42',
			payableReference: 'ORD-42',
			idempotencyKey: 'idemp-auth-42',
			paymentSourceToken: 'pm_card_visa',
			returnUrl: 'https://shop.example.com/_payments/return/' . str_repeat('a', 64),
			description: 'Order #42',
			customerEmail: 'buyer@example.com',
		), $config);

		expect($authOutcome->status)->toBe(TransactionStatus::Success);
		expect($authOutcome->externalReference)->toBe('pi_auth_101');
		expect($transport->requests[0]['method'])->toBe('POST');
		expect($transport->requests[0]['url'])->toBe('https://api.stripe.com/v1/payment_intents');
		expect($transport->requests[0]['headers']['Authorization'])->toBe('Bearer sk_test_fake_key_999');
		expect($transport->requests[0]['headers']['Content-Type'])->toBe('application/x-www-form-urlencoded');
		expect($transport->requests[0]['headers']['Idempotency-Key'])->toBe('idemp-auth-42');
		expect($transport->requests[0]['parsedBody']['capture_method'])->toBe('manual');
		expect($transport->requests[0]['parsedBody']['amount'])->toBe('10000');
		expect($transport->requests[0]['parsedBody']['currency'])->toBe('eur');
		expect($transport->requests[0]['parsedBody']['confirm'])->toBe('true');
		expect($transport->requests[0]['parsedBody']['payment_method'])->toBe('pm_card_visa');
		expect($transport->requests[0]['parsedBody']['metadata']['tx_hash'])->toBe(str_repeat('a', 64));

		// 2. Authorize triggering 3DS requires_action redirect
		$transport->pushJson(200, [
			'id' => 'pi_3ds_102',
			'status' => 'requires_action',
			'amount' => 5000,
			'currency' => 'eur',
			'client_secret' => 'pi_3ds_102_secret_xyz',
			'next_action' => [
				'type' => 'redirect_to_url',
				'redirect_to_url' => [
					'url' => 'https://hooks.stripe.com/3ds/redirect/test',
				],
			],
		]);

		$redirectOutcome = $gateway->authorize(new PaymentIntentRequest(
			amount: Money::fromMinor(5000, 'EUR'),
			paymentSourceToken: 'pm_card_3ds',
			returnUrl: 'https://shop.example.com/_payments/return/hash1',
		), $config);

		expect($redirectOutcome->status)->toBe(TransactionStatus::Redirect);
		expect($redirectOutcome->redirectUrl)->toBe('https://hooks.stripe.com/3ds/redirect/test');
		expect($redirectOutcome->externalReference)->toBe('pi_3ds_102');

		// 3. Partial capture
		$transport->pushJson(200, [
			'id' => 'pi_auth_101',
			'status' => 'succeeded',
			'amount' => 10000,
			'amount_received' => 6000,
			'currency' => 'eur',
		]);

		$authRecord = new TransactionRecord(
			id: 'tx-1',
			hash: str_repeat('a', 64),
			parentId: null,
			gatewayHandle: 'stripe',
			driverKey: 'stripe',
			type: TransactionType::Authorize,
			status: TransactionStatus::Success,
			amount: Money::fromMinor(10000, 'EUR'),
			paymentAmount: Money::fromMinor(10000, 'EUR'),
			fxRate: '1.00000000',
			taxMinor: 0,
			invoiceNumber: '',
			invoicePdfUrl: '',
			idempotencyKey: '',
			externalReference: 'pi_auth_101',
			payableModule: 'Shop',
			payableType: 'order',
			payableId: '42',
			payableReference: 'ORD-42',
			contactId: null,
			userId: 0,
			paymentSourceId: null,
			message: '',
			responseData: [],
			createdAt: '',
			updatedAt: '',
		);

		$capOutcome = $gateway->capture($authRecord, Money::fromMinor(6000, 'EUR'), $config);
		expect($capOutcome->status)->toBe(TransactionStatus::Success);
		expect($capOutcome->externalReference)->toBe('pi_auth_101');
		expect($capOutcome->settledAmount?->amountMinor)->toBe(6000);
		expect($transport->requests[2]['url'])->toBe('https://api.stripe.com/v1/payment_intents/pi_auth_101/capture');
		expect($transport->requests[2]['parsedBody']['amount_to_capture'])->toBe('6000');

		// 4. Partial refund with custom reason mapped safely
		$transport->pushJson(200, [
			'id' => 're_201',
			'status' => 'succeeded',
			'amount' => 2500,
			'currency' => 'eur',
		]);

		$refundOutcome = $gateway->refund($authRecord, Money::fromMinor(2500, 'EUR'), 'Partial item return', $config);
		expect($refundOutcome->status)->toBe(TransactionStatus::Success);
		expect($refundOutcome->externalReference)->toBe('re_201');
		expect($refundOutcome->settledAmount?->amountMinor)->toBe(2500);
		expect($transport->requests[3]['url'])->toBe('https://api.stripe.com/v1/refunds');
		expect($transport->requests[3]['parsedBody']['payment_intent'])->toBe('pi_auth_101');
		expect($transport->requests[3]['parsedBody']['amount'])->toBe('2500');
		expect($transport->requests[3]['parsedBody']['reason'])->toBe('requested_by_customer');
		expect($transport->requests[3]['parsedBody']['metadata']['reason'])->toBe('Partial item return');

		// 5. Void
		$transport->pushJson(200, [
			'id' => 'pi_auth_101',
			'status' => 'canceled',
		]);
		$voidOutcome = $gateway->void($authRecord, $config);
		expect($voidOutcome->status)->toBe(TransactionStatus::Success);
		expect($transport->requests[4]['url'])->toBe('https://api.stripe.com/v1/payment_intents/pi_auth_101/cancel');

		// 6. Zero-decimal JPY and two-decimal compatibility ISK minor unit conversion
		$transport->pushJson(200, [
			'id' => 'pi_jpy_1',
			'status' => 'succeeded',
			'amount' => 1500,
			'amount_received' => 1500,
			'currency' => 'jpy',
		]);
		$jpyOutcome = $gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(1500, 'JPY'),
			paymentSourceToken: 'pm_card_jpy',
		), $config);
		expect($transport->requests[5]['parsedBody']['amount'])->toBe('1500');
		expect($jpyOutcome->settledAmount?->amountMinor)->toBe(1500);
		expect($jpyOutcome->settledAmount?->minorUnits)->toBe(0);

		$transport->pushJson(200, [
			'id' => 'pi_isk_1',
			'status' => 'succeeded',
			'amount' => 50000,
			'amount_received' => 50000,
			'currency' => 'isk',
		]);
		$iskOutcome = $gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(500, 'ISK'),
			paymentSourceToken: 'pm_card_isk',
		), $config);
		expect($transport->requests[6]['parsedBody']['amount'])->toBe('50000');
		expect($iskOutcome->settledAmount?->amountMinor)->toBe(500);
		expect($iskOutcome->settledAmount?->minorUnits)->toBe(0);

		// 7. Zero-amount SetupIntent flow
		$transport->pushJson(200, [
			'id' => 'seti_zero_1',
			'status' => 'succeeded',
			'payment_method' => 'pm_saved_0',
		]);
		$zeroOutcome = $gateway->purchase(new PaymentIntentRequest(
			amount: Money::zero('EUR'),
			paymentSourceToken: 'pm_saved_0',
		), $config);
		expect($zeroOutcome->status)->toBe(TransactionStatus::Success);
		expect($zeroOutcome->externalReference)->toBe('seti_zero_1');
		expect($zeroOutcome->settledAmount?->amountMinor)->toBe(0);
		expect($transport->requests[7]['url'])->toBe('https://api.stripe.com/v1/setup_intents');
	});

	it('executes hosted checkout session purchase, overlay pending intent, and completeReturn expansion', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		$config = [
			'secret_key' => 'sk_test_hosted',
			'publishable_key' => 'pk_test_hosted',
		];

		// Overlay / client-confirmed PaymentIntent without payment_method -> Pending with clientSecret
		$transport->pushJson(200, [
			'id' => 'pi_overlay_1',
			'status' => 'requires_payment_method',
			'amount' => 4200,
			'currency' => 'eur',
			'client_secret' => 'pi_overlay_1_secret_888',
		]);
		$overlayOutcome = $gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(4200, 'EUR'),
		), $config);
		expect($overlayOutcome->status)->toBe(TransactionStatus::Pending);
		expect($overlayOutcome->redirectData['overlay'])->toBeTrue();
		expect($overlayOutcome->redirectData['clientSecret'])->toBe('pi_overlay_1_secret_888');
		expect($transport->requests[0]['parsedBody']['capture_method'])->toBe('automatic');

		// Hosted Checkout Session
		$transport->pushJson(200, [
			'id' => 'cs_test_901',
			'url' => 'https://checkout.stripe.com/c/pay/cs_test_901',
			'status' => 'open',
			'payment_status' => 'unpaid',
		]);
		$hostedOutcome = $gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(7900, 'USD'),
			returnUrl: 'https://shop.example.com/_payments/return/' . str_repeat('b', 64),
			cancelUrl: 'https://shop.example.com/cancel',
			description: 'Pro License',
			customerEmail: 'customer@example.com',
			metadata: ['checkout_mode' => 'hosted'],
		), $config);

		expect($hostedOutcome->status)->toBe(TransactionStatus::Redirect);
		expect($hostedOutcome->externalReference)->toBe('cs_test_901');
		expect($hostedOutcome->redirectUrl)->toBe('https://checkout.stripe.com/c/pay/cs_test_901');
		expect($transport->requests[1]['url'])->toBe('https://api.stripe.com/v1/checkout/sessions');
		expect($transport->requests[1]['parsedBody']['mode'])->toBe('payment');
		expect($transport->requests[1]['parsedBody']['payment_intent_data']['capture_method'])->toBe('automatic');
		expect($transport->requests[1]['parsedBody']['line_items'][0]['price_data']['unit_amount'])->toBe('7900');

		// completeReturn on Checkout Session expands payment_intent
		$transport->pushJson(200, [
			'id' => 'cs_test_901',
			'status' => 'complete',
			'payment_status' => 'paid',
			'currency' => 'usd',
			'total_details' => ['amount_tax' => 790],
			'payment_intent' => [
				'id' => 'pi_from_cs_901',
				'status' => 'succeeded',
				'amount' => 8690,
				'amount_received' => 8690,
				'currency' => 'usd',
			],
		]);

		$csTx = new TransactionRecord(
			id: 'tx-cs-1',
			hash: str_repeat('b', 64),
			parentId: null,
			gatewayHandle: 'stripe',
			driverKey: 'stripe',
			type: TransactionType::Purchase,
			status: TransactionStatus::Redirect,
			amount: Money::fromMinor(7900, 'USD'),
			paymentAmount: Money::fromMinor(7900, 'USD'),
			fxRate: '1.00000000',
			taxMinor: 0,
			invoiceNumber: '',
			invoicePdfUrl: '',
			idempotencyKey: '',
			externalReference: 'cs_test_901',
			payableModule: 'Shop',
			payableType: 'order',
			payableId: '901',
			payableReference: 'ORD-901',
			contactId: null,
			userId: 0,
			paymentSourceId: null,
			message: '',
			responseData: [],
			createdAt: '',
			updatedAt: '',
		);

		$completedCs = $gateway->completeReturn($csTx, ['session_id' => 'cs_test_901'], $config);
		expect($completedCs->status)->toBe(TransactionStatus::Success);
		expect($completedCs->externalReference)->toBe('pi_from_cs_901');
		expect($completedCs->taxMinor)->toBe(790);
		expect($completedCs->settledAmount?->amountMinor)->toBe(8690);
		expect($transport->requests[2]['url'])->toBe(
			'https://api.stripe.com/v1/checkout/sessions/cs_test_901?expand[]=payment_intent&expand[]=payment_intent.latest_charge.balance_transaction'
		);

		// completeReturn on PaymentIntent
		$transport->pushJson(200, [
			'id' => 'pi_3ds_102',
			'status' => 'requires_payment_method',
			'currency' => 'eur',
			'last_payment_error' => ['message' => '3DS authentication failed.'],
		]);
		$piTx = TransactionRecord::fromRow([
			'id' => 'tx-pi-1',
			'hash' => str_repeat('c', 64),
			'type' => 'purchase',
			'status' => 'redirect',
			'amount_minor' => 5000,
			'currency' => 'EUR',
			'external_reference' => 'pi_3ds_102',
		]);
		$failedPi = $gateway->completeReturn($piTx, [], $config);
		expect($failedPi->status)->toBe(TransactionStatus::Failed);
		expect($failedPi->message)->toBe('3DS authentication failed.');
		expect($transport->requests[3]['url'])->toBe('https://api.stripe.com/v1/payment_intents/pi_3ds_102?expand[]=latest_charge.balance_transaction');

		// Security: reject untrusted return ID substitution, path traversal, hash mismatch, underpayment, and SetupIntent on positive amount
		expect(fn () => $gateway->completeReturn($csTx, ['session_id' => 'cs_attacker_paid'], $config))
			->toThrow(WireException::class);
		expect(fn () => $gateway->completeReturn($piTx, ['session_id' => 'cs_attacker_paid'], $config))
			->toThrow(WireException::class);
		expect(fn () => $gateway->completeReturn($piTx, ['setup_intent' => 'seti_attacker_free'], $config))
			->toThrow(WireException::class);
		expect(fn () => $gateway->completeReturn($piTx, ['payment_intent' => '../customers/cus_1'], $config))
			->toThrow(WireException::class);

		$emptyRefTx = TransactionRecord::fromRow([
			'id' => 'tx-empty-ref',
			'hash' => str_repeat('e', 64),
			'type' => 'purchase',
			'status' => 'redirect',
			'amount_minor' => 5000,
			'currency' => 'EUR',
			'external_reference' => '',
		]);
		expect(fn () => $gateway->completeReturn($emptyRefTx, ['payment_intent' => '../customers/cus_1'], $config))
			->toThrow(WireException::class);

		$transport->pushJson(200, [
			'id' => 'pi_3ds_102',
			'status' => 'succeeded',
			'currency' => 'eur',
			'amount' => 5000,
			'amount_received' => 5000,
			'metadata' => ['tx_hash' => str_repeat('f', 64)],
		]);
		expect(fn () => $gateway->completeReturn($piTx, [], $config))
			->toThrow(WireException::class);

		$transport->pushJson(200, [
			'id' => 'pi_3ds_102',
			'status' => 'succeeded',
			'currency' => 'eur',
			'amount' => 5000,
			'amount_received' => 100,
		]);
		expect(fn () => $gateway->completeReturn($piTx, [], $config))
			->toThrow(WireException::class);

		$transport->pushJson(200, [
			'id' => 'pi_3ds_102',
			'status' => 'succeeded',
			'currency' => 'usd',
			'amount' => 5000,
			'amount_received' => 5000,
		]);
		expect(fn () => $gateway->completeReturn($piTx, [], $config))
			->toThrow(WireException::class);

		$setiNonZeroTx = TransactionRecord::fromRow([
			'id' => 'tx-seti-nonzero',
			'hash' => str_repeat('e', 64),
			'type' => 'purchase',
			'status' => 'redirect',
			'amount_minor' => 5000,
			'currency' => 'EUR',
			'external_reference' => 'seti_paid_free',
		]);
		$transport->pushJson(200, [
			'id' => 'seti_paid_free',
			'status' => 'succeeded',
		]);
		expect(fn () => $gateway->completeReturn($setiNonZeroTx, [], $config))
			->toThrow(WireException::class);

		// Capture and refund reject currency mismatch or non-positive amounts
		expect(fn () => $gateway->capture($piTx, Money::fromMinor(1000, 'USD'), $config))
			->toThrow(WireException::class);
		expect(fn () => $gateway->capture($piTx, Money::fromMinor(0, 'EUR'), $config))
			->toThrow(WireException::class);
		expect(fn () => $gateway->refund($piTx, Money::fromMinor(1000, 'USD'), '', $config))
			->toThrow(WireException::class);
		expect(fn () => $gateway->refund($piTx, Money::fromMinor(0, 'EUR'), '', $config))
			->toThrow(WireException::class);
	});

	it('executes saved sources, subscriptions, and billing portal flows', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		$config = [
			'secret_key' => 'sk_test_subs',
			'publishable_key' => 'pk_test_subs',
		];

		// 1. SetupIntent with customer search + creation
		$transport
			->pushJson(200, ['data' => []])
			->pushJson(200, ['id' => 'cus_new_1', 'email' => 'alice@example.com'])
			->pushJson(200, [
				'id' => 'seti_1',
				'client_secret' => 'seti_1_secret_x',
				'status' => 'requires_payment_method',
				'customer' => 'cus_new_1',
			]);

		$setup = $gateway->createSetupIntent([
			'email' => 'alice@example.com',
			'name' => 'Alice',
			'contact_id' => 'contact-uuid-1',
		], $config);
		expect($setup['setupIntentId'])->toBe('seti_1');
		expect($setup['customerId'])->toBe('cus_new_1');
		expect($setup['publishableKey'])->toBe('pk_test_subs');

		// 2. createSource retrieves PM & attaches to customer
		$transport
			->pushJson(200, [
				'id' => 'pm_visa_1',
				'type' => 'card',
				'customer' => null,
				'card' => [
					'brand' => 'visa',
					'last4' => '4242',
					'exp_month' => 11,
					'exp_year' => 2031,
					'fingerprint' => 'fp_abc',
				],
			])
			->pushJson(200, [
				'id' => 'pm_visa_1',
				'type' => 'card',
				'customer' => 'cus_new_1',
				'card' => [
					'brand' => 'visa',
					'last4' => '4242',
					'exp_month' => 11,
					'exp_year' => 2031,
					'fingerprint' => 'fp_abc',
				],
			]);

		$createdSource = $gateway->createSource([
			'payment_method' => 'pm_visa_1',
			'stripe_customer_id' => 'cus_new_1',
		], $config);
		expect($createdSource['token'])->toBe('pm_visa_1');
		expect($createdSource['brand'])->toBe('visa');
		expect($createdSource['last4'])->toBe('4242');
		expect($createdSource['meta']['stripe_customer_id'])->toBe('cus_new_1');
		expect($transport->requests[4]['url'])->toBe('https://api.stripe.com/v1/payment_methods/pm_visa_1/attach');

		// 3. deleteSource detaches PM
		$transport->pushJson(200, ['id' => 'pm_visa_1', 'customer' => null]);
		$srcRecord = new PaymentSourceRecord(
			id: 'src-1',
			gatewayHandle: 'stripe',
			driverKey: 'stripe',
			contactId: null,
			userId: 41,
			token: 'pm_visa_1',
			brand: 'visa',
			last4: '4242',
			expMonth: 11,
			expYear: 2031,
			label: 'VISA •••• 4242',
			isDefault: true,
			meta: [],
			createdAt: '',
		);
		expect($gateway->deleteSource($srcRecord, $config))->toBeTrue();
		expect($transport->requests[5]['url'])->toBe('https://api.stripe.com/v1/payment_methods/pm_visa_1/detach');

		// 4. Subscriptions lifecycle
		$transport
			->pushJson(200, [
				'id' => 'sub_1',
				'customer' => 'cus_new_1',
				'status' => 'active',
				'current_period_start' => 1_750_000_000,
				'current_period_end' => 1_752_678_400,
				'cancel_at_period_end' => false,
				'items' => ['data' => [['id' => 'si_1', 'price' => ['id' => 'price_basic']]]],
			])
			->pushJson(200, [
				'id' => 'sub_1',
				'items' => ['data' => [['id' => 'si_1', 'price' => ['id' => 'price_basic']]]],
			])
			->pushJson(200, [
				'id' => 'sub_1',
				'customer' => 'cus_new_1',
				'status' => 'active',
				'items' => ['data' => [['id' => 'si_1', 'price' => ['id' => 'price_pro']]]],
			])
			->pushJson(200, [
				'id' => 'sub_1',
				'status' => 'active',
				'pause_collection' => ['behavior' => 'void'],
			])
			->pushJson(200, [
				'id' => 'sub_1',
				'status' => 'active',
				'pause_collection' => null,
			])
			->pushJson(200, [
				'id' => 'sub_1',
				'status' => 'active',
				'cancel_at_period_end' => true,
			])
			->pushJson(200, [
				'id' => 'sub_1',
				'status' => 'active',
				'cancel_at_period_end' => false,
			])
			->pushJson(200, [
				'id' => 'sub_1',
				'status' => 'canceled',
			])
			->pushJson(200, [
				'id' => 'bps_1',
				'url' => 'https://billing.stripe.com/p/session/test_bps_1',
			]);

		$createdSub = $gateway->createSubscription([
			'stripe_customer_id' => 'cus_new_1',
			'plan_ref' => 'price_basic',
			'default_payment_method' => 'pm_visa_1',
		], $config);
		expect($createdSub['subscriptionId'])->toBe('sub_1');
		expect($createdSub['planRef'])->toBe('price_basic');

		$switched = $gateway->switchPlan('sub_1', 'price_pro', $config);
		expect($switched['planRef'])->toBe('price_pro');
		$switchReq = $transport->requests[8];
		expect($switchReq['url'])->toBe('https://api.stripe.com/v1/subscriptions/sub_1');
		expect($switchReq['parsedBody']['items'][0]['id'])->toBe('si_1');
		expect($switchReq['parsedBody']['items'][0]['price'])->toBe('price_pro');
		expect($switchReq['parsedBody']['proration_behavior'])->toBe('create_prorations');

		$paused = $gateway->pauseSubscription('sub_1', $config);
		expect($paused['status'])->toBe('paused');
		expect($transport->requests[9]['parsedBody']['pause_collection']['behavior'])->toBe('void');

		$resumed = $gateway->resumeSubscription('sub_1', $config);
		expect($resumed['status'])->toBe('active');
		expect($transport->requests[10]['parsedBody']['pause_collection'])->toBe('');

		$canceling = $gateway->cancelSubscription('sub_1', false, $config);
		expect($canceling['status'])->toBe('canceling');
		expect($canceling['cancelAtPeriodEnd'])->toBeTrue();
		expect($transport->requests[11]['parsedBody']['cancel_at_period_end'])->toBe('true');

		$reactivated = $gateway->reactivateSubscription('sub_1', $config);
		expect($reactivated['status'])->toBe('active');
		expect($reactivated['cancelAtPeriodEnd'])->toBeFalse();
		expect($transport->requests[12]['parsedBody']['cancel_at_period_end'])->toBe('false');

		$canceledNow = $gateway->cancelSubscription('sub_1', true, $config);
		expect($canceledNow['status'])->toBe('canceled');
		expect($transport->requests[13]['method'])->toBe('DELETE');

		$portalUrl = $gateway->customerPortalUrl('cus_new_1', 'https://shop.example.com/account', $config);
		expect($portalUrl)->toBe('https://billing.stripe.com/p/session/test_bps_1');
		expect($transport->requests[14]['url'])->toBe('https://api.stripe.com/v1/billing_portal/sessions');
	});

	it('throws WireException on invalid configuration and non-2xx Stripe errors', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);

		expect(fn () => $gateway->purchase(new PaymentIntentRequest(Money::fromMinor(1000, 'EUR')), []))
			->toThrow(WireException::class);

		expect(fn () => $gateway->purchase(
			new PaymentIntentRequest(Money::fromMinor(1000, 'EUR')),
			['secret_key' => 'sk_test_1', 'api_base_url' => 'http://insecure.example.com/v1']
		))->toThrow(WireException::class);

		$transport->pushJson(402, [
			'error' => [
				'type' => 'card_error',
				'code' => 'card_declined',
				'decline_code' => 'insufficient_funds',
				'message' => 'Your card has insufficient funds.',
			],
		]);

		try {
			$gateway->purchase(new PaymentIntentRequest(
				amount: Money::fromMinor(2500, 'EUR'),
				paymentSourceToken: 'pm_declined',
			), ['secret_key' => 'sk_test_secret_never_leak']);
			expect(false)->toBeTrue();
		} catch (WireException $e) {
			expect($e->getMessage())->toContain('card_declined');
			expect($e->getMessage())->toContain('insufficient funds');
			expect($e->getMessage())->not->toContain('sk_test_secret_never_leak');
		}
	});

	it('verifies and maps payment, refund, checkout, subscription, and invoice webhooks', function (): void {
		$now = time();
		$secret = 'whsec_webhook_matrix_123';
		$gateway = new StripeGateway(new FakeStripeHttpTransport());
		$config = ['webhook_secret' => $secret, 'webhook_tolerance_seconds' => 300];
		$expectedSubKeys = [
			'external_subscription_id',
			'external_customer_id',
			'status',
			'plan_ref',
			'current_period_start',
			'current_period_end',
			'trial_ends_at',
			'cancel_at_period_end',
			'invoice_id',
			'invoice_number',
			'invoice_pdf_url',
			'amount_minor',
			'tax_minor',
			'currency',
			'event_kind',
		];

		// 1. checkout.session.completed with tx_hash and tax
		$csBody = (string) json_encode([
			'id' => 'evt_cs_1',
			'type' => 'checkout.session.completed',
			'data' => [
				'object' => [
					'id' => 'cs_live_1',
					'payment_intent' => 'pi_live_1',
					'payment_status' => 'paid',
					'currency' => 'eur',
					'total_details' => ['amount_tax' => 380],
					'metadata' => ['tx_hash' => str_repeat('d', 64)],
				],
			],
		]);
		$csEvent = $gateway->verifyAndParseWebhook(
			$csBody,
			['Stripe-Signature' => StripeSignatureVerifier::sign($csBody, $secret, $now)],
			$config
		);
		expect($csEvent->newStatus)->toBe(TransactionStatus::Success);
		expect($csEvent->transactionExternalReference)->toBe('cs_live_1');
		expect($csEvent->transactionHash)->toBe(str_repeat('d', 64));
		expect($csEvent->taxMinor)->toBe(380);

		// 2. charge.refunded resolves payment_intent
		$refundBody = (string) json_encode([
			'id' => 'evt_ref_1',
			'type' => 'charge.refunded',
			'data' => [
				'object' => [
					'id' => 'ch_1',
					'payment_intent' => 'pi_live_1',
					'amount' => 2000,
					'amount_refunded' => 1000,
					'currency' => 'eur',
				],
			],
		]);
		$refundEvent = $gateway->verifyAndParseWebhook(
			$refundBody,
			['stripe-signature' => StripeSignatureVerifier::sign($refundBody, $secret, $now)],
			$config
		);
		expect($refundEvent->transactionExternalReference)->toBe('pi_live_1');
		expect($refundEvent->newStatus)->toBeNull();

		// 3. customer.subscription.paused populates canonical _subscription
		$subBody = (string) json_encode([
			'id' => 'evt_sub_1',
			'type' => 'customer.subscription.paused',
			'data' => [
				'object' => [
					'id' => 'sub_99',
					'customer' => 'cus_99',
					'status' => 'active',
					'currency' => 'eur',
					'pause_collection' => ['behavior' => 'void'],
					'current_period_start' => 1_750_000_000,
					'current_period_end' => 1_752_678_400,
					'trial_end' => 1_749_500_000,
					'cancel_at_period_end' => false,
					'items' => [
						'data' => [
							[
								'id' => 'si_99',
								'price' => ['id' => 'price_99', 'unit_amount' => 4900, 'currency' => 'eur'],
							],
						],
					],
				],
			],
		]);
		$subEvent = $gateway->verifyAndParseWebhook(
			$subBody,
			['stripe-signature' => StripeSignatureVerifier::sign($subBody, $secret, $now)],
			$config
		);
		expect(array_keys($subEvent->payload['_subscription']))->toBe($expectedSubKeys);
		expect($subEvent->payload['_subscription']['external_subscription_id'])->toBe('sub_99');
		expect($subEvent->payload['_subscription']['external_customer_id'])->toBe('cus_99');
		expect($subEvent->payload['_subscription']['status'])->toBe('paused');
		expect($subEvent->payload['_subscription']['plan_ref'])->toBe('price_99');
		expect($subEvent->payload['_subscription']['amount_minor'])->toBe(4900);
		expect($subEvent->payload['_subscription']['event_kind'])->toBe('paused');

		// 4. invoice.paid populates invoiceNumber, invoicePdfUrl, taxMinor, and _subscription
		$invBody = (string) json_encode([
			'id' => 'evt_inv_1',
			'type' => 'invoice.paid',
			'data' => [
				'object' => [
					'id' => 'in_99',
					'number' => 'INV-2026-0099',
					'invoice_pdf' => 'https://pay.stripe.com/invoice/acct_1/in_99/pdf',
					'subscription' => 'sub_99',
					'customer' => 'cus_99',
					'payment_intent' => 'pi_inv_99',
					'currency' => 'eur',
					'amount_paid' => 5831,
					'tax' => 931,
					'lines' => [
						'data' => [
							[
								'price' => ['id' => 'price_99'],
								'period' => ['start' => 1_750_000_000, 'end' => 1_752_678_400],
							],
						],
					],
				],
			],
		]);
		$invEvent = $gateway->verifyAndParseWebhook(
			$invBody,
			['stripe-signature' => StripeSignatureVerifier::sign($invBody, $secret, $now)],
			$config
		);
		expect($invEvent->newStatus)->toBe(TransactionStatus::Success);
		expect($invEvent->transactionExternalReference)->toBe('pi_inv_99');
		expect($invEvent->invoiceNumber)->toBe('INV-2026-0099');
		expect($invEvent->invoicePdfUrl)->toBe('https://pay.stripe.com/invoice/acct_1/in_99/pdf');
		expect($invEvent->taxMinor)->toBe(931);
		expect(array_keys($invEvent->payload['_subscription']))->toBe($expectedSubKeys);
		expect($invEvent->payload['_subscription']['invoice_id'])->toBe('in_99');
		expect($invEvent->payload['_subscription']['invoice_number'])->toBe('INV-2026-0099');
		expect($invEvent->payload['_subscription']['amount_minor'])->toBe(5831);
		expect($invEvent->payload['_subscription']['tax_minor'])->toBe(931);
		expect($invEvent->payload['_subscription']['event_kind'])->toBe('invoice_paid');

		// 5. invoice.payment_failed falls back from amount_paid=0 to amount_due
		$invFailBody = (string) json_encode([
			'id' => 'evt_inv_fail_1',
			'type' => 'invoice.payment_failed',
			'data' => [
				'object' => [
					'id' => 'in_fail_99',
					'number' => 'INV-2026-0100',
					'hosted_invoice_url' => 'https://invoice.stripe.com/i/acct_1/in_fail_99',
					'subscription' => 'sub_99',
					'customer' => 'cus_99',
					'payment_intent' => 'pi_inv_fail_99',
					'currency' => 'eur',
					'amount_paid' => 0,
					'amount_due' => 4900,
					'total' => 4900,
					'lines' => [
						'data' => [
							[
								'price' => ['id' => 'price_99'],
							],
						],
					],
				],
			],
		]);
		$invFailEvent = $gateway->verifyAndParseWebhook(
			$invFailBody,
			['stripe-signature' => StripeSignatureVerifier::sign($invFailBody, $secret, $now)],
			$config
		);
		expect($invFailEvent->newStatus)->toBe(TransactionStatus::Failed);
		expect($invFailEvent->payload['_subscription']['status'])->toBe('past_due');
		expect($invFailEvent->payload['_subscription']['amount_minor'])->toBe(4900);
		expect($invFailEvent->payload['_subscription']['event_kind'])->toBe('invoice_payment_failed');
		expect($invFailEvent->invoicePdfUrl)->toBe('https://invoice.stripe.com/i/acct_1/in_fail_99');
	});

	it('wires lazily into Payments and executes full ledger, hosted return, saved source, and webhook round-trip', function (): void {
		$payments = \ProcessWire\bootPaymentsStripeForTesting();
		expect($payments->drivers()->hasDriver('stripe'))->toBeTrue();
		expect($payments->drivers()->getDriver('stripe'))->toBeInstanceOf(StripeGateway::class);

		$webhookSecret = 'whsec_e2e_' . bin2hex(random_bytes(8));
		$gwEntry = $payments->gateways()->saveGateway([
			'handle' => 'stripe-test',
			'title' => 'Stripe Test',
			'driver_key' => 'stripe',
			'mode' => 'sandbox',
			'is_active' => 1,
			'credentials' => [
				'secret_key' => 'sk_test_wire_integration_123',
				'webhook_secret' => $webhookSecret,
			],
			'settings' => [
				'publishable_key' => 'pk_test_wire_integration_123',
				'webhook_tolerance_seconds' => 300,
			],
		]);

		$fake = new FakeStripeHttpTransport();
		$payments->setHttpTransport($fake);

		try {
			// Verify credentials are encrypted at rest
			$rawCreds = (string) $gwEntry->getUnformatted('credentials_json');
			expect(str_contains($rawCreds, 'sk_test_wire_integration_123'))->toBeFalse();
			expect(str_contains($rawCreds, 'enc:v1:'))->toBeTrue();

			$payableId = 'order-stripe-' . bin2hex(random_bytes(4));

			// 1. Authorize -> Capture -> Refund via Payments ledger
			$fake
				->pushJson(200, [
					'id' => 'pi_wire_auth_1',
					'status' => 'requires_capture',
					'amount' => 10000,
					'currency' => 'eur',
				])
				->pushJson(200, [
					'id' => 'pi_wire_auth_1',
					'status' => 'succeeded',
					'amount' => 10000,
					'amount_received' => 4000,
					'currency' => 'eur',
				])
				->pushJson(200, [
					'id' => 're_wire_1',
					'status' => 'succeeded',
					'amount' => 1500,
					'currency' => 'eur',
				]);

			$authTx = $payments->authorize(new PaymentIntentRequest(
				amount: Money::fromMinor(10000, 'EUR'),
				gatewayHandle: 'stripe-test',
				payableModule: 'PaymentsStripeTest',
				payableType: 'order',
				payableId: $payableId,
				payableReference: 'ORD-STR-1',
				paymentSourceToken: 'pm_card_test',
			));
			expect($authTx->status)->toBe(TransactionStatus::Success);
			expect($authTx->externalReference)->toBe('pi_wire_auth_1');

			$capTx = $payments->capture($authTx, Money::fromMinor(4000, 'EUR'));
			expect($capTx->status)->toBe(TransactionStatus::Success);

			$refTx = $payments->refund($capTx, Money::fromMinor(1500, 'EUR'), 'Partial return');
			expect($refTx->status)->toBe(TransactionStatus::Success);

			$summary = $payments->summaryForPayable('PaymentsStripeTest', 'order', $payableId);
			expect($summary->authorized->amountMinor)->toBe(10000);
			expect($summary->captured->amountMinor)->toBe(4000);
			expect($summary->refunded->amountMinor)->toBe(1500);

			// 2. Hosted Checkout -> Inbound Webhook settlement & idempotency
			$fake->pushJson(200, [
				'id' => 'cs_wire_hosted_1',
				'url' => 'https://checkout.stripe.com/c/pay/cs_wire_hosted_1',
				'status' => 'open',
				'payment_status' => 'unpaid',
			]);

			$hostedPayable = 'order-stripe-wh-' . bin2hex(random_bytes(4));
			$redirectTx = $payments->purchase(new PaymentIntentRequest(
				amount: Money::fromMinor(5500, 'EUR'),
				gatewayHandle: 'stripe-test',
				payableModule: 'PaymentsStripeTest',
				payableType: 'order',
				payableId: $hostedPayable,
				metadata: ['checkout_mode' => 'hosted'],
			));
			expect($redirectTx->status)->toBe(TransactionStatus::Redirect);

			$whPayload = (string) json_encode([
				'id' => 'evt_wire_cs_' . bin2hex(random_bytes(4)),
				'type' => 'checkout.session.completed',
				'data' => [
					'object' => [
						'id' => 'cs_wire_hosted_1',
						'payment_status' => 'paid',
						'currency' => 'eur',
						'total_details' => ['amount_tax' => 500],
						'metadata' => ['tx_hash' => $redirectTx->hash],
					],
				],
			]);

			// Invalid signature -> 401
			$badWh = $payments->webhooks()->handleIncoming('stripe-test', $whPayload, [
				'stripe-signature' => 't=' . time() . ',v1=' . str_repeat('0', 64),
			]);
			expect($badWh['status'])->toBe(401);
			expect($badWh['webhookStatus'])->toBe(WebhookStatus::Failed);

			// Valid signature -> 200 and settles transaction
			$sig = StripeSignatureVerifier::sign($whPayload, $webhookSecret, time());
			$goodWh = $payments->webhooks()->handleIncoming('stripe-test', $whPayload, [
				'stripe-signature' => $sig,
			]);
			expect($goodWh['status'])->toBe(200);
			expect($goodWh['duplicate'])->toBeFalse();
			expect($goodWh['webhookStatus'])->toBe(WebhookStatus::Processed);

			$settledTx = $payments->service()->getTransaction($redirectTx->id);
			expect($settledTx?->status)->toBe(TransactionStatus::Success);
			expect($settledTx?->taxMinor)->toBe(500);

			// Duplicate delivery -> idempotent 200
			$dupWh = $payments->webhooks()->handleIncoming('stripe-test', $whPayload, [
				'stripe-signature' => $sig,
			]);
			expect($dupWh['status'])->toBe(200);
			expect($dupWh['duplicate'])->toBeTrue();

			// 3. Saved Source round-trip
			$fake
				->pushJson(200, ['data' => []])
				->pushJson(200, ['id' => 'cus_wire_1'])
				->pushJson(200, ['id' => 'pm_wire_saved_1', 'type' => 'card', 'customer' => null, 'card' => ['brand' => 'mastercard', 'last4' => '4444', 'exp_month' => 8, 'exp_year' => 2030]])
				->pushJson(200, ['id' => 'pm_wire_saved_1', 'type' => 'card', 'customer' => 'cus_wire_1', 'card' => ['brand' => 'mastercard', 'last4' => '4444', 'exp_month' => 8, 'exp_year' => 2030]])
				->pushJson(200, ['id' => 'pm_wire_saved_1', 'customer' => null]);

			$savedSource = $payments->sources()->saveSource(
				gatewayHandle: 'stripe-test',
				sourcePayload: ['payment_method' => 'pm_wire_saved_1', 'email' => 'member@example.com'],
				contactId: null,
				userId: 41,
				setDefault: true,
			);
			expect($savedSource->token)->toBe('pm_wire_saved_1');
			expect($savedSource->brand)->toBe('mastercard');
			expect($savedSource->last4)->toBe('4444');

			expect($payments->sources()->deleteSource($savedSource->id, null, 41, false))->toBeTrue();
		} finally {
			$payments->setHttpTransport(new WireHttpTransport());
			$payments->gateways()->deleteGateway($gwEntry->id);
		}
	});

	it('discovers and boots PaymentsStripe lazily via Payments::pullDriverModules() without eager autoloading', function (): void {
		$info = (require dirname(__DIR__, 2) . '/PaymentsStripe.info.php');
		expect($info['autoload'])->toBeFalse()
			->and($info['singular'])->toBeTrue()
			->and($info['paymentsDriver'])->toBeTrue();

		$payments = bootPaymentsStripeForTesting();
		$payments->resetPullDiscoveryCache();
		$drivers = $payments->drivers();
		$drivers->reset();

		$resolved = $drivers->getDriver('stripe');
		expect($resolved->driverKey())->toBe('stripe');
	});

	it('implements InvoiceGatewayInterface for Invoices, Checkout Sessions, PaymentIntents, and Payments facade', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		expect($gateway)->toBeInstanceOf(\Totoglu\Payments\Contract\InvoiceGatewayInterface::class);

		$config = [
			'secret_key' => 'sk_test_fake_inv_999',
			'publishable_key' => 'pk_test_fake_inv_999',
		];

		$makeTx = static fn (string $extRef, array $resp = []): TransactionRecord => new TransactionRecord(
			id: 'tx-stripe-' . $extRef,
			hash: 'h1',
			parentId: null,
			gatewayHandle: 'stripe_test',
			driverKey: 'stripe',
			type: TransactionType::Purchase,
			status: TransactionStatus::Success,
			amount: Money::fromMinor(7900, 'USD'),
			paymentAmount: Money::fromMinor(7900, 'USD'),
			fxRate: '1.00000000',
			taxMinor: 0,
			invoiceNumber: '',
			invoicePdfUrl: '',
			idempotencyKey: 'idem-' . $extRef,
			externalReference: $extRef,
			payableModule: 'Orders',
			payableType: 'order',
			payableId: '501',
			payableReference: 'ORD-501',
			contactId: null,
			userId: 0,
			paymentSourceId: null,
			message: '',
			responseData: $resp,
			createdAt: '2026-04-01 10:00:00',
			updatedAt: '2026-04-01 10:00:00',
		);

		// 1. Direct Stripe Invoice (in_...)
		$transport->pushJson(200, [
			'id' => 'in_live_1001',
			'number' => 'STR-2026-1001',
			'invoice_pdf' => 'https://pay.stripe.com/invoice/acct_1/in_live_1001/pdf',
			'currency' => 'usd',
			'tax' => 790,
			'status' => 'paid',
		]);
		$invRes = $gateway->fetchInvoice($makeTx('in_live_1001'), $config);
		expect($invRes['invoiceNumber'])->toBe('STR-2026-1001')
			->and($invRes['invoicePdfUrl'])->toBe('https://pay.stripe.com/invoice/acct_1/in_live_1001/pdf')
			->and($invRes['taxMinor'])->toBe(790)
			->and($invRes['status'])->toBe(TransactionStatus::Success);

		// 2. Checkout Session (cs_...) with expanded invoice
		$transport->pushJson(200, [
			'id' => 'cs_live_2001',
			'status' => 'complete',
			'payment_status' => 'paid',
			'currency' => 'usd',
			'total_details' => ['amount_tax' => 500],
			'invoice' => [
				'id' => 'in_cs_2001',
				'number' => 'STR-CS-2001',
				'invoice_pdf' => 'https://pay.stripe.com/invoice/acct_1/in_cs_2001/pdf',
				'currency' => 'usd',
				'status' => 'paid',
			],
		]);
		$csInvRes = $gateway->fetchInvoice($makeTx('cs_live_2001'), $config);
		expect($csInvRes['invoiceNumber'])->toBe('STR-CS-2001')
			->and($csInvRes['invoicePdfUrl'])->toBe('https://pay.stripe.com/invoice/acct_1/in_cs_2001/pdf')
			->and($csInvRes['taxMinor'])->toBe(500)
			->and($csInvRes['status'])->toBe(TransactionStatus::Success);

		// 3. Checkout Session (cs_...) without invoice -> falls back to payment_intent.latest_charge.receipt_url
		$transport->pushJson(200, [
			'id' => 'cs_live_2002',
			'status' => 'complete',
			'payment_status' => 'paid',
			'currency' => 'usd',
			'invoice' => null,
			'payment_intent' => [
				'id' => 'pi_cs_2002',
				'status' => 'succeeded',
				'latest_charge' => [
					'id' => 'ch_cs_2002',
					'receipt_number' => '2002-9911',
					'receipt_url' => 'https://pay.stripe.com/receipts/payment/ch_cs_2002',
				],
			],
		]);
		$csReceiptRes = $gateway->fetchInvoice($makeTx('cs_live_2002'), $config);
		expect($csReceiptRes['invoiceNumber'])->toBe('2002-9911')
			->and($csReceiptRes['invoicePdfUrl'])->toBe('https://pay.stripe.com/receipts/payment/ch_cs_2002')
			->and($csReceiptRes['status'])->toBe(TransactionStatus::Success);

		// 4. PaymentIntent (pi_...) linked to invoice (in_...) -> fetches /invoices/{in_id}
		$transport->pushJson(200, [
			'id' => 'pi_live_3001',
			'status' => 'succeeded',
			'invoice' => 'in_from_pi_3001',
		]);
		$transport->pushJson(200, [
			'id' => 'in_from_pi_3001',
			'number' => 'STR-PI-3001',
			'hosted_invoice_url' => 'https://invoice.stripe.com/i/acct_1/in_from_pi_3001',
			'currency' => 'usd',
			'tax' => 320,
			'status' => 'paid',
		]);
		$piInvRes = $gateway->fetchInvoice($makeTx('pi_live_3001'), $config);
		expect($piInvRes['invoiceNumber'])->toBe('STR-PI-3001')
			->and($piInvRes['invoicePdfUrl'])->toBe('https://invoice.stripe.com/i/acct_1/in_from_pi_3001')
			->and($piInvRes['taxMinor'])->toBe(320)
			->and($piInvRes['status'])->toBe(TransactionStatus::Success);

		// 5. Standalone PaymentIntent (pi_...) -> falls back to latest_charge.receipt_url
		$transport->pushJson(200, [
			'id' => 'pi_live_3002',
			'status' => 'succeeded',
			'latest_charge' => [
				'id' => 'ch_live_3002',
				'receipt_number' => '3002-1122',
				'receipt_url' => 'https://pay.stripe.com/receipts/payment/ch_live_3002',
			],
		]);
		$piReceiptRes = $gateway->fetchInvoice($makeTx('pi_live_3002'), $config);
		expect($piReceiptRes['invoiceNumber'])->toBe('3002-1122')
			->and($piReceiptRes['invoicePdfUrl'])->toBe('https://pay.stripe.com/receipts/payment/ch_live_3002')
			->and($piReceiptRes['status'])->toBe(TransactionStatus::Success);

		// 6. End-to-end with Payments facade: listInvoicesForUser, resolveInvoicePdfUrl (DB update), customerPortalUrlForUser (responseData.customer)
		$payments = bootPaymentsStripeForTesting();
		$pw = \ProcessWire\ProcessWire::getCurrentInstance();
		expect($pw)->not->toBeNull();
		$origTransport = $payments->http();
		$payments->setHttpTransport($transport);

		$gwHandle = 'stripe_inv_' . substr(bin2hex(random_bytes(4)), 0, 8);
		$gwEntry = $payments->gateways()->saveGateway([
			'title' => 'Stripe Invoice Test',
			'handle' => $gwHandle,
			'driver_key' => 'stripe',
			'mode' => 'sandbox',
			'is_active' => 1,
			'credentials' => $config,
		]);

		$buyer = $pw->users->add('stripe_inv_buyer_' . substr(bin2hex(random_bytes(3)), 0, 6));
		$buyer->pass = 'Str0ngPass!99';
		$buyer->save();
		$txId = '';

		try {
			$tx = $payments->tables()->insertTransaction([
				'id' => sprintf('%08x-%04x-4%03x-8%03x-%012x', random_int(0, 0xffffffff), random_int(0, 0xffff), random_int(0, 0x0fff), random_int(0, 0x0fff), random_int(0, 0xffffffffffff)),
				'hash' => bin2hex(random_bytes(32)),
				'gateway_handle' => $gwHandle,
				'driver_key' => 'stripe',
				'type' => 'purchase',
				'status' => 'success',
				'amount_minor' => 7900,
				'currency' => 'USD',
				'payment_amount_minor' => 7900,
				'payment_currency' => 'USD',
				'tax_minor' => 0,
				'invoice_number' => '',
				'invoice_pdf_url' => '',
				'external_reference' => 'pi_e2e_4001',
				'payable_module' => 'Orders',
				'payable_type' => 'order',
				'payable_id' => 'ord-4001',
				'payable_reference' => 'Order #4001',
				'user_id' => (int) $buyer->id,
				'response_json' => json_encode(['customer' => 'cus_e2e_4001'], JSON_THROW_ON_ERROR),
			]);
			$txId = $tx->id;

			$list = $payments->listInvoicesForUser($buyer);
			expect($list)->toHaveCount(1)
				->and($list[0]['source'])->toBe('transaction')
				->and($list[0]['hasInvoicePdf'])->toBeTrue()
				->and($list[0]['customerPortalAvailable'])->toBeTrue();

			$transport->pushJson(200, [
				'id' => 'pi_e2e_4001',
				'status' => 'succeeded',
				'latest_charge' => [
					'id' => 'ch_e2e_4001',
					'receipt_number' => '4001-8899',
					'receipt_url' => 'https://pay.stripe.com/receipts/payment/ch_e2e_4001',
				],
			]);
			$resolvedUrl = $payments->resolveInvoicePdfUrl($txId, $buyer);
			expect($resolvedUrl)->toBe('https://pay.stripe.com/receipts/payment/ch_e2e_4001');

			$reloaded = $payments->tables()->findTransactionById($txId);
			expect($reloaded?->invoiceNumber)->toBe('4001-8899')
				->and($reloaded?->invoicePdfUrl)->toBe('https://pay.stripe.com/receipts/payment/ch_e2e_4001');

			$transport->pushJson(200, [
				'id' => 'bps_e2e_4001',
				'url' => 'https://billing.stripe.com/p/session/test_e2e_4001',
			]);
			$portalUrl = $payments->customerPortalUrlForUser($buyer, '/account/billing');
			expect($portalUrl)->toBe('https://billing.stripe.com/p/session/test_e2e_4001');
		} finally {
			$payments->setHttpTransport($origTransport);
			if ($txId !== '') {
				$db = $pw->database;
				$tbl = $db->escapeTable($payments->tables()->tableName(\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_TRANSACTIONS));
				$stmt = $db->prepare("DELETE FROM `{$tbl}` WHERE `id` = :id");
				$stmt->bindValue(':id', $txId, \PDO::PARAM_STR);
				$db->execute($stmt);
			}
			$payments->gateways()->deleteGateway($gwEntry->id);
			if ($buyer->id > 0) {
				$pw->users->delete($buyer);
			}
		}
	});

	it('supports Global Platform v1.1 contracts: disputes, external refunds, fees/net, status check, and seat quantity updates', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		expect($gateway)->toBeInstanceOf(\Totoglu\Payments\Contract\TransactionStatusGatewayInterface::class)
			->and($gateway)->toBeInstanceOf(\Totoglu\Payments\Contract\QuantitySubscriptionGatewayInterface::class);

		$secret = 'whsec_v11_test_secret';
		$now = time();
		$config = [
			'secret_key' => 'sk_test_v11_999',
			'webhook_secret' => $secret,
		];

		// 1. charge.dispute.created populates dispute metadata
		$dispRaw = (string) json_encode([
			'id' => 'evt_dp_1',
			'type' => 'charge.dispute.created',
			'data' => [
				'object' => [
					'id' => 'dp_live_1',
					'payment_intent' => 'pi_live_99',
					'amount' => 7900,
					'currency' => 'usd',
					'reason' => 'fraudulent',
					'status' => 'needs_response',
				],
			],
		]);
		$dispEvt = $gateway->verifyAndParseWebhook(
			$dispRaw,
			['stripe-signature' => StripeSignatureVerifier::sign($dispRaw, $secret, $now)],
			$config
		);
		expect($dispEvt->transactionExternalReference)->toBe('pi_live_99')
			->and($dispEvt->dispute)->not->toBeNull()
			->and($dispEvt->dispute['externalDisputeId'] ?? '')->toBe('dp_live_1')
			->and($dispEvt->dispute['action'] ?? '')->toBe('opened')
			->and($dispEvt->dispute['amountMinor'] ?? 0)->toBe(7900);

		// 2. charge.succeeded with expanded balance_transaction extracts feeMinor & netMinor
		$chRaw = (string) json_encode([
			'id' => 'evt_ch_fee_1',
			'type' => 'charge.succeeded',
			'data' => [
				'object' => [
					'id' => 'ch_fee_1',
					'payment_intent' => 'pi_fee_1',
					'amount' => 10000,
					'currency' => 'usd',
					'status' => 'succeeded',
					'balance_transaction' => [
						'id' => 'txn_bt_1',
						'currency' => 'usd',
						'fee' => 320,
						'net' => 9680,
					],
				],
			],
		]);
		$chEvt = $gateway->verifyAndParseWebhook(
			$chRaw,
			['stripe-signature' => StripeSignatureVerifier::sign($chRaw, $secret, $now)],
			$config
		);
		expect($chEvt->feeMinor)->toBe(320)
			->and($chEvt->netMinor)->toBe(9680);

		// 3. updateSubscriptionQuantity calls GET + POST /subscriptions/{id}
		$transport->pushJson(200, [
			'id' => 'sub_str_qty_1',
			'items' => ['data' => [['id' => 'si_item_1', 'quantity' => 1]]],
		]);
		$transport->pushJson(200, [
			'id' => 'sub_str_qty_1',
			'status' => 'active',
			'items' => ['data' => [['id' => 'si_item_1', 'quantity' => 4]]],
		]);
		$qtyRes = $gateway->updateSubscriptionQuantity('sub_str_qty_1', 4, $config);
		expect($qtyRes['status'])->toBe('active');
	});

	it('supports v1.2 metered usage reporting and Connect marketplace split payments, accounts, and transfers', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		$config = [
			'secret_key' => 'sk_test_v12_market',
			'publishable_key' => 'pk_test_v12_market',
		];

		// 1. Metered usage reporting (POST /billing/meter_events)
		$transport->pushJson(200, [
			'identifier' => 'usage_req_1',
			'event_name' => 'api_requests',
		]);
		$usageRes = $gateway->reportUsage('sub_mtr_1', 'api_requests', 250, 'usage_req_1', $config, [
			'external_customer_id' => 'cus_mtr_1',
			'timestamp' => 1_760_000_000,
		]);
		expect($usageRes['identifier'])->toBe('usage_req_1')
			->and($usageRes['quantity'])->toBe(250)
			->and($usageRes['customerId'])->toBe('cus_mtr_1');
		$meterReq = $transport->requests[0];
		expect($meterReq['url'])->toContain('/billing/meter_events')
			->and($meterReq['body'])->toContain('event_name=api_requests')
			->and($meterReq['body'])->toContain('stripe_customer_id')
			->and($meterReq['body'])->toContain('cus_mtr_1');

		// 2. Single-vendor destination charge PaymentIntent with transfer_data + application_fee_amount
		$transport->pushJson(200, [
			'id' => 'pi_connect_1',
			'status' => 'succeeded',
			'currency' => 'eur',
			'amount' => 10000,
			'amount_received' => 10000,
		]);
		$splitOutcome = $gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(10000, 'EUR'),
			paymentSourceToken: 'pm_card_visa',
			platformFeeMinor: 1000,
			splits: [
				['destination' => 'acct_vendor_1', 'amountMinor' => 9000],
			],
		), $config);
		expect($splitOutcome->status)->toBe(TransactionStatus::Success);
		$piReq = $transport->requests[1];
		expect($piReq['url'])->toContain('/payment_intents')
			->and($piReq['body'])->toContain('acct_vendor_1')
			->and($piReq['body'])->toContain('application_fee_amount=1000');

		// 3. Multi-vendor PaymentIntent emits transfer_group
		$transport->pushJson(200, [
			'id' => 'pi_connect_multi',
			'status' => 'succeeded',
			'currency' => 'eur',
			'amount' => 10000,
			'amount_received' => 10000,
		]);
		$gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(10000, 'EUR'),
			payableReference: 'ORD-MULTI-1',
			paymentSourceToken: 'pm_card_visa',
			splits: [
				['destination' => 'acct_v1', 'amountMinor' => 5000],
				['destination' => 'acct_v2', 'amountMinor' => 5000],
			],
		), $config);
		expect($transport->requests[2]['body'])->toContain('transfer_group=ORD-MULTI-1');

		// 4. createSubMerchantAccount (POST /accounts)
		$transport->pushJson(200, [
			'id' => 'acct_new_seller_1',
			'charges_enabled' => false,
			'payouts_enabled' => false,
		]);
		$acct = $gateway->createSubMerchantAccount([
			'type' => 'express',
			'country' => 'DE',
			'email' => 'vendor@example.test',
		], $config);
		expect($acct['accountId'])->toBe('acct_new_seller_1')
			->and($acct['status'])->toBe('pending_onboarding')
			->and($transport->requests[3]['url'])->toContain('/accounts');

		// 5. createTransfer (POST /transfers)
		$transport->pushJson(200, [
			'id' => 'tr_payout_1',
			'destination' => 'acct_new_seller_1',
			'amount' => 4500,
			'currency' => 'eur',
		]);
		$transfer = $gateway->createTransfer('acct_new_seller_1', Money::fromMinor(4500, 'EUR'), 'ch_src_1', $config);
		expect($transfer['transferId'])->toBe('tr_payout_1')
			->and($transfer['amountMinor'])->toBe(4500)
			->and($transport->requests[4]['url'])->toContain('/transfers')
			->and($transport->requests[4]['body'])->toContain('source_transaction=ch_src_1');
	});

	it('enforces return tx_hash binding, resolves cs_ Checkout Sessions on refund, handles refund/setup webhooks, scrubs secrets, and types api_base_url as url', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		$secretKey = 'sk_test_supersecret_99887766';
		$webhookSecret = 'whsec_test_audit_9988';
		$config = [
			'secret_key' => $secretKey,
			'webhook_secret' => $webhookSecret,
			'webhook_tolerance_seconds' => 300,
		];

		// 1. configSchema api_base_url is typed 'url'
		$byName = [];
		foreach ($gateway->configSchema() as $field) {
			$byName[$field['name']] = $field;
		}
		expect($byName['api_base_url']['type'] ?? null)->toBe('url');

		$makeAuditTx = static fn (string $extRef, string $hash): TransactionRecord => new TransactionRecord(
			id: 'tx-audit-' . substr($hash, 0, 8),
			hash: $hash,
			parentId: null,
			gatewayHandle: 'stripe-test',
			driverKey: 'stripe',
			type: TransactionType::Purchase,
			status: TransactionStatus::Pending,
			amount: Money::fromMinor(5000, 'EUR'),
			paymentAmount: Money::fromMinor(5000, 'EUR'),
			fxRate: '1.000000',
			taxMinor: 0,
			invoiceNumber: '',
			invoicePdfUrl: '',
			idempotencyKey: 'idem-' . substr($hash, 0, 8),
			externalReference: $extRef,
			payableModule: 'Shop',
			payableType: 'order',
			payableId: '1',
			payableReference: 'ORD-1',
			contactId: null,
			userId: 0,
			paymentSourceId: null,
			message: '',
			responseData: [],
			createdAt: '2026-12-01 00:00:00',
			updatedAt: '2026-12-01 00:00:00',
		);

		// 2. P0-1: empty externalReference rejects unrelated paid PaymentIntent lacking metadata.tx_hash
		$emptyRefTx = $makeAuditTx('', 'local_expected_hash_1');
		$transport->pushJson(200, [
			'id' => 'pi_unrelated_1',
			'status' => 'succeeded',
			'amount' => 5000,
			'amount_received' => 5000,
			'currency' => 'eur',
			'metadata' => [],
		]);
		expect(fn() => $gateway->completeReturn($emptyRefTx, ['payment_intent' => 'pi_unrelated_1'], $config))
			->toThrow(WireException::class, 'Stripe transaction hash metadata is required and must match.');

		// Also rejects non-pi_ prefix on empty externalReference fallback
		expect(fn() => $gateway->completeReturn($emptyRefTx, ['payment_intent' => 'ch_wrong_prefix'], $config))
			->toThrow(WireException::class, 'Invalid Stripe PaymentIntent identifier.');

		// 3. P1-1: refund() resolves cs_ Hosted Checkout Session to PaymentIntent via GET /checkout/sessions/{id}
		$csTx = $makeAuditTx('cs_live_settled_1', 'cs_hash_1');
		$transport
			->pushJson(200, [
				'id' => 'cs_live_settled_1',
				'payment_intent' => 'pi_resolved_from_cs_1',
			])
			->pushJson(200, [
				'id' => 're_from_cs_1',
				'status' => 'succeeded',
				'amount' => 5000,
				'currency' => 'eur',
			]);
		$refundOutcome = $gateway->refund($csTx, Money::fromMinor(5000, 'EUR'), 'Customer return', $config);
		expect($refundOutcome->status)->toBe(TransactionStatus::Success)
			->and($refundOutcome->externalReference)->toBe('re_from_cs_1');

		// 4. P1-2: charge.refund.updated does not overwrite parent PI status; setup_intent.setup_failed maps to Failed
		$now = time();
		$refundUpdBody = (string) json_encode([
			'id' => 'evt_ref_upd_1',
			'type' => 'charge.refund.updated',
			'data' => [
				'object' => [
					'id' => 're_upd_1',
					'payment_intent' => 'pi_parent_1',
					'status' => 'failed',
					'failure_reason' => 'expired_or_canceled_card',
					'amount' => 2000,
					'currency' => 'eur',
				],
			],
		]);
		$refundUpdEvt = $gateway->verifyAndParseWebhook(
			$refundUpdBody,
			['stripe-signature' => StripeSignatureVerifier::sign($refundUpdBody, $webhookSecret, $now)],
			$config
		);
		expect($refundUpdEvt->newStatus)->toBe(TransactionStatus::Failed)
			->and($refundUpdEvt->transactionExternalReference)->toBe('re_upd_1')
			->and($refundUpdEvt->message)->toContain('expired_or_canceled_card');

		$setupFailBody = (string) json_encode([
			'id' => 'evt_seti_fail_1',
			'type' => 'setup_intent.setup_failed',
			'data' => [
				'object' => [
					'id' => 'seti_fail_1',
					'status' => 'requires_payment_method',
					'last_setup_error' => ['message' => 'Card authentication failed'],
				],
			],
		]);
		$setupFailEvt = $gateway->verifyAndParseWebhook(
			$setupFailBody,
			['stripe-signature' => StripeSignatureVerifier::sign($setupFailBody, $webhookSecret, $now)],
			$config
		);
		expect($setupFailEvt->newStatus)->toBe(TransactionStatus::Failed)
			->and($setupFailEvt->message)->toContain('Card authentication failed');

		// 5. P1-3: StripeHttpClient scrubs secret key from 401 API error messages
		$transport->pushJson(401, [
			'error' => [
				'type' => 'invalid_request_error',
				'message' => "Invalid API Key provided: {$secretKey}",
			],
		]);
		try {
			$gateway->fetchTransactionStatus($csTx, $config);
			expect(false)->toBeTrue();
		} catch (WireException $e) {
			expect($e->getMessage())->not->toContain($secretKey)
				->and($e->getMessage())->toContain('[REDACTED]');
		}
	});

	it('executes full Payments orchestrator E2E flows: saved-source customer binding, Authorize->Capture refund webhooks, cumulative charge.refunded, invoice.voided on paused sub, and 3-decimal KWD', function (): void {
		$boot = bootPaymentsStripeForTesting();
		$payments = $boot['payments'];
		$entries = \ProcessWire\Entries::requireInstance($payments);
		$suffix = bin2hex(random_bytes(3));
		$gwHandle = 'stripe-e2e-' . $suffix;
		$planHandle = 'stripe-e2e-plan-' . $suffix;
		$whSecret = 'whsec_e2e_' . $suffix;

		$transport = new FakeStripeHttpTransport();
		$prevTransport = $payments->http();
		$payments->setHttpTransport($transport);

		$gwEntry = $payments->gateways()->saveGateway([
			'handle' => $gwHandle,
			'title' => 'Stripe E2E',
			'driver_key' => 'stripe',
			'mode' => 'sandbox',
			'is_active' => 1,
			'credentials' => [
				'secret_key' => 'sk_test_e2e_' . $suffix,
				'publishable_key' => 'pk_test_e2e_' . $suffix,
				'webhook_secret' => $whSecret,
			],
			'settings' => [
				'capture_method' => 'manual',
			],
		]);
		$planEntry = $entries->create(\Totoglu\Payments\Storage\PaymentsBlueprints::TYPE_PLANS, [
			'handle' => $planHandle,
			'title' => 'Stripe E2E Plan',
			'amount_minor' => 2900,
			'currency' => 'EUR',
			'billing_interval' => 'month',
			'interval_count' => 1,
			'setup_fee_minor' => 500,
			'gateway_handle' => $gwHandle,
			'gateway_plan_refs' => [$gwHandle => 'price_e2e_' . $suffix],
			'is_active' => 1,
		]);
		$planEntry->status = \Totoglu\Entries\Entity\EntryItem::STATUS_PUBLISHED;
		$entries->save($planEntry);

		try {
			// 1. purchase() always uses capture_method=automatic even when gateway setting is manual
			$transport->pushJson(200, [
				'id' => 'pi_e2e_auto_' . $suffix,
				'status' => 'succeeded',
				'amount' => 4500,
				'amount_received' => 4500,
				'currency' => 'eur',
				'latest_charge' => [
					'id' => 'ch_e2e_auto_' . $suffix,
					'balance_transaction' => ['fee' => 150, 'net' => 4350, 'currency' => 'eur'],
				],
			]);
			$txAuto = $payments->purchase(new PaymentIntentRequest(
				amount: Money::fromMinor(4500, 'EUR'),
				gatewayHandle: $gwHandle,
				payableModule: 'StripeE2E',
				payableType: 'order',
				payableId: 'ord-auto-' . $suffix,
				payableReference: 'ORD-AUTO-' . $suffix,
				cardData: ['payment_method' => 'pm_card_visa'],
			));
			expect($txAuto->status)->toBe(TransactionStatus::Success)
				->and($txAuto->feeMinor)->toBe(150)
				->and($txAuto->netMinor)->toBe(4350)
				->and($transport->requests[0]['parsedBody']['capture_method'] ?? '')->toBe('automatic')
				->and($transport->requests[0]['parsedBody']['metadata']['tx_hash'] ?? '')->toBe($txAuto->hash);

			// 2. Cumulative charge.refunded without refunds.data never double-records an existing API refund
			$transport->pushJson(200, [
				'id' => 're_e2e_api_1',
				'status' => 'succeeded',
				'amount' => 1000,
				'currency' => 'eur',
			]);
			$apiRef = $payments->refund($txAuto, Money::fromMinor(1000, 'EUR'), 'API partial refund');
			expect($apiRef->status)->toBe(TransactionStatus::Success);

			$chRefBody1 = (string) json_encode([
				'id' => 'evt_ch_ref_1_' . $suffix,
				'type' => 'charge.refunded',
				'data' => [
					'object' => [
						'id' => 'ch_e2e_auto_' . $suffix,
						'payment_intent' => $txAuto->externalReference,
						'amount' => 4500,
						'amount_refunded' => 1000,
						'currency' => 'eur',
					],
				],
			]);
			$whRef1 = $payments->webhooks()->handleIncoming($gwHandle, $chRefBody1, [
				'Stripe-Signature' => StripeSignatureVerifier::sign($chRefBody1, $whSecret, time()),
			]);
			expect($whRef1['status'])->toBe(200);

			// Second partial refund from dashboard (cumulative 2500) records ONLY delta 1500
			$chRefBody2 = (string) json_encode([
				'id' => 'evt_ch_ref_2_' . $suffix,
				'type' => 'charge.refunded',
				'data' => [
					'object' => [
						'id' => 'ch_e2e_auto_' . $suffix,
						'payment_intent' => $txAuto->externalReference,
						'amount' => 4500,
						'amount_refunded' => 2500,
						'currency' => 'eur',
					],
				],
			]);
			$whRef2 = $payments->webhooks()->handleIncoming($gwHandle, $chRefBody2, [
				'Stripe-Signature' => StripeSignatureVerifier::sign($chRefBody2, $whSecret, time()),
			]);
			expect($whRef2['status'])->toBe(200);
			$refundChildren = array_values(array_filter(
				$payments->tables()->findChildTransactions($txAuto->id),
				static fn (TransactionRecord $c): bool => $c->type === TransactionType::Refund
			));
			expect($refundChildren)->toHaveCount(2)
				->and($refundChildren[0]->paymentAmount->amountMinor)->toBe(1000)
				->and($refundChildren[1]->paymentAmount->amountMinor)->toBe(1500);

			// 3. Saved source passes matching customer=cus_... on purchase() and subscribe() + setup fee
			$transport->pushJson(200, ['data' => []]);
			$transport->pushJson(200, ['id' => 'cus_e2e_' . $suffix, 'email' => 'saved@example.test']);
			$transport->pushJson(200, [
				'id' => 'pm_e2e_' . $suffix,
				'type' => 'card',
				'customer' => null,
				'card' => ['brand' => 'visa', 'last4' => '4242', 'exp_month' => 12, 'exp_year' => 2030],
			]);
			$transport->pushJson(200, [
				'id' => 'pm_e2e_' . $suffix,
				'type' => 'card',
				'customer' => 'cus_e2e_' . $suffix,
				'card' => ['brand' => 'visa', 'last4' => '4242', 'exp_month' => 12, 'exp_year' => 2030],
			]);
			$savedSrc = $payments->sources()->saveSource(
				gatewayHandle: $gwHandle,
				sourcePayload: ['payment_method' => 'pm_e2e_' . $suffix, 'email' => 'saved@example.test'],
				contactId: null,
				userId: 41,
				setDefault: true,
			);

			$reqCountBeforeSaved = count($transport->requests);
			$transport->pushJson(200, [
				'id' => 'pi_e2e_saved_' . $suffix,
				'status' => 'succeeded',
				'amount' => 1200,
				'amount_received' => 1200,
				'currency' => 'eur',
			]);
			$txSaved = $payments->purchase(new PaymentIntentRequest(
				amount: Money::fromMinor(1200, 'EUR'),
				gatewayHandle: $gwHandle,
				payableModule: 'StripeE2E',
				payableType: 'order',
				payableId: 'ord-saved-' . $suffix,
				userId: 41,
				paymentSourceId: $savedSrc->id,
			));
			expect($txSaved->status)->toBe(TransactionStatus::Success)
				->and($transport->requests[$reqCountBeforeSaved]['parsedBody']['customer'] ?? '')->toBe('cus_e2e_' . $suffix)
				->and($transport->requests[$reqCountBeforeSaved]['parsedBody']['payment_method'] ?? '')->toBe('pm_e2e_' . $suffix);

			// 4. Subscription with setup_fee_minor (via /v1/invoiceitems) + latest_invoice + paused sub survives invoice.voided + paid invoice not downgraded by customer.subscription.updated
			$reqCountBeforeSub = count($transport->requests);
			$transport->pushJson(200, [
				'id' => 'ii_e2e_setup_' . $suffix,
				'customer' => 'cus_e2e_' . $suffix,
				'amount' => 500,
				'currency' => 'eur',
			]);
			$transport->pushJson(200, [
				'id' => 'sub_e2e_' . $suffix,
				'customer' => 'cus_e2e_' . $suffix,
				'status' => 'active',
				'current_period_start' => time(),
				'current_period_end' => time() + 2592000,
				'latest_invoice' => [
					'id' => 'in_e2e_init_' . $suffix,
					'number' => 'INV-E2E-INIT',
					'invoice_pdf' => 'https://pay.stripe.com/in_e2e_init.pdf',
				],
			]);
			$sub = $payments->subscriptions()->subscribe([
				'plan_handle' => $planHandle,
				'gateway_handle' => $gwHandle,
				'user_id' => 41,
				'payment_source_id' => $savedSrc->id,
				'customer_email' => 'saved@example.test',
			]);
			expect($sub->externalSubscriptionId)->toBe('sub_e2e_' . $suffix)
				->and($transport->requests[$reqCountBeforeSub]['url'])->toBe('https://api.stripe.com/v1/invoiceitems')
				->and($transport->requests[$reqCountBeforeSub]['parsedBody']['amount'] ?? '')->toBe('500')
				->and($transport->requests[$reqCountBeforeSub + 1]['parsedBody']['customer'] ?? '')->toBe('cus_e2e_' . $suffix)
				->and($transport->requests[$reqCountBeforeSub + 1]['parsedBody']['default_payment_method'] ?? '')->toBe('pm_e2e_' . $suffix)
				->and(isset($transport->requests[$reqCountBeforeSub + 1]['parsedBody']['add_invoice_items']))->toBeFalse();

			// Pause subscription, then receive invoice.voided -> must stay paused (NOT canceled!)
			$transport->pushJson(200, [
				'id' => 'sub_e2e_' . $suffix,
				'customer' => 'cus_e2e_' . $suffix,
				'status' => 'active',
				'pause_collection' => ['behavior' => 'void'],
			]);
			$pausedSub = $payments->subscriptions()->pause($sub->id, 'Seasonal pause');
			expect($pausedSub->status->value)->toBe('paused');

			$voidInvBody = (string) json_encode([
				'id' => 'evt_inv_void_' . $suffix,
				'type' => 'invoice.voided',
				'data' => [
					'object' => [
						'id' => 'in_e2e_void_' . $suffix,
						'subscription' => 'sub_e2e_' . $suffix,
						'customer' => 'cus_e2e_' . $suffix,
						'currency' => 'eur',
						'amount_due' => 2900,
						'status' => 'void',
					],
				],
			]);
			$payments->webhooks()->handleIncoming($gwHandle, $voidInvBody, [
				'Stripe-Signature' => StripeSignatureVerifier::sign($voidInvBody, $whSecret, time()),
			]);
			expect($payments->subscriptions()->getSubscription($sub->id)?->status->value)->toBe('paused');

			// customer.subscription.updated echoing latest_invoice must NOT downgrade paid initial invoice to open
			$subUpdBody = (string) json_encode([
				'id' => 'evt_sub_upd_' . $suffix,
				'type' => 'customer.subscription.updated',
				'data' => [
					'object' => [
						'id' => 'sub_e2e_' . $suffix,
						'customer' => 'cus_e2e_' . $suffix,
						'status' => 'active',
						'pause_collection' => ['behavior' => 'void'],
						'latest_invoice' => 'in_e2e_init_' . $suffix,
					],
				],
			]);
			$payments->webhooks()->handleIncoming($gwHandle, $subUpdBody, [
				'Stripe-Signature' => StripeSignatureVerifier::sign($subUpdBody, $whSecret, time()),
			]);
			$initInv = $payments->tables()->findInvoiceByExternalId($gwHandle, 'in_e2e_init_' . $suffix);
			expect($initInv?->status)->toBe('paid');

			// 5. 3-decimal KWD rounding (divisible by 10 for Stripe)
			$stripeDriver = $payments->drivers()->getDriver('stripe');
			expect($stripeDriver)->toBeInstanceOf(StripeGateway::class);
			if ($stripeDriver instanceof StripeGateway) {
				expect($stripeDriver->toStripeMinorAmount(Money::fromMinor(12345, 'KWD', 3)))->toBe(12350)
					->and($stripeDriver->toStripeMinorAmount(Money::fromMinor(5000, 'IQD', 3)))->toBe(5000);
			}
		} finally {
			$payments->setHttpTransport($prevTransport);
			$db = $payments->wire()->database;
			$tables = $payments->tables();
			foreach ([
				\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_SUBSCRIPTION_EVENTS,
				\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_SUBSCRIPTION_INVOICES,
			] as $tblKey) {
				try {
					$t = $db->escapeTable($tables->tableName($tblKey));
					$subTbl = $db->escapeTable($tables->tableName(\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_SUBSCRIPTIONS));
					$st = $db->prepare("DELETE FROM `{$t}` WHERE `subscription_id` IN (SELECT `id` FROM `{$subTbl}` WHERE `gateway_handle` = :gw)");
					$st->bindValue(':gw', $gwHandle, \PDO::PARAM_STR);
					$db->execute($st);
				} catch (\Throwable) {
				}
			}
			foreach ([
				\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_SUBSCRIPTIONS,
				\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_TRANSACTIONS,
				\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_SOURCES,
				\Totoglu\Payments\Storage\PaymentsTableManager::TABLE_WEBHOOK_EVENTS,
			] as $tblKey) {
				try {
					$t = $db->escapeTable($tables->tableName($tblKey));
					$st = $db->prepare("DELETE FROM `{$t}` WHERE `gateway_handle` = :gw");
					$st->bindValue(':gw', $gwHandle, \PDO::PARAM_STR);
					$db->execute($st);
				} catch (\Throwable) {
				}
			}
			$entries->delete($planEntry->id, true);
			$entries->delete($gwEntry->id, true);
		}
	});

	it('prevents Void/Capture false settlement on requires_capture, handles failed/canceled refund updates, and supports setup_fee_product_id', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		$whSecret = 'whsec_s1_s3_test';
		$cfg = [
			'secret_key' => 'sk_test_s1_s3_123456',
			'webhook_secret' => $whSecret,
			'_reconcile' => true,
		];

		// 1. Void tx reconciled while PI is still requires_capture -> Pending (NOT Success!)
		$voidTx = TransactionRecord::fromRow([
			'id' => 'tx-void-1',
			'hash' => str_repeat('a', 64),
			'type' => TransactionType::Void->value,
			'status' => TransactionStatus::Pending->value,
			'amount_minor' => 5000,
			'currency' => 'USD',
			'payment_amount_minor' => 5000,
			'payment_currency' => 'USD',
			'external_reference' => 'pi_void_hold',
		]);
		$transport->pushJson(200, ['id' => 'pi_void_hold', 'status' => 'requires_capture', 'amount' => 5000, 'currency' => 'usd', 'metadata' => ['tx_hash' => str_repeat('f', 64)]]);
		expect($gateway->fetchTransactionStatus($voidTx, $cfg)->status)->toBe(TransactionStatus::Pending);

		// Void tx reconciled when PI is already succeeded -> Failed (NOT Success!)
		$transport->pushJson(200, ['id' => 'pi_void_hold', 'status' => 'succeeded', 'amount' => 5000, 'amount_received' => 5000, 'currency' => 'usd', 'metadata' => ['tx_hash' => str_repeat('f', 64)]]);
		expect($gateway->fetchTransactionStatus($voidTx, $cfg)->status)->toBe(TransactionStatus::Failed);

		// 2. Capture tx reconciled while PI is still requires_capture (with parent tx_hash) -> Pending (NOT Success!)
		$captureTx = TransactionRecord::fromRow([
			'id' => 'tx-cap-1',
			'hash' => str_repeat('b', 64),
			'type' => TransactionType::Capture->value,
			'status' => TransactionStatus::Processing->value,
			'amount_minor' => 5000,
			'currency' => 'USD',
			'payment_amount_minor' => 5000,
			'payment_currency' => 'USD',
			'external_reference' => 'pi_cap_uncap',
		]);
		$transport->pushJson(200, ['id' => 'pi_cap_uncap', 'status' => 'requires_capture', 'amount' => 5000, 'currency' => 'usd', 'metadata' => ['tx_hash' => str_repeat('e', 64)]]);
		expect($gateway->fetchTransactionStatus($captureTx, $cfg)->status)->toBe(TransactionStatus::Pending);

		// 2b. completeReturn() on Capture with empty externalReference still enforces requireTxHashMatch=true
		$emptyCapTx = TransactionRecord::fromRow([
			'id' => 'tx-cap-empty-ext',
			'hash' => str_repeat('b', 64),
			'type' => TransactionType::Capture->value,
			'status' => TransactionStatus::Pending->value,
			'amount_minor' => 5000,
			'currency' => 'USD',
			'payment_amount_minor' => 5000,
			'payment_currency' => 'USD',
			'external_reference' => '',
		]);
		$transport->pushJson(200, ['id' => 'pi_attacker_1', 'status' => 'succeeded', 'amount' => 5000, 'amount_received' => 5000, 'currency' => 'usd', 'metadata' => ['tx_hash' => str_repeat('9', 64)]]);
		expect(static fn() => $gateway->completeReturn($emptyCapTx, ['payment_intent' => 'pi_attacker_1'], $cfg))
			->toThrow(\ProcessWire\WireException::class);

		// 3. charge.refund.updated with status=failed transitions refund ref to Failed with transactionHash=null (never hijacks parent)
		$failRefBody = (string) json_encode([
			'id' => 'evt_ref_fail_1',
			'type' => 'charge.refund.updated',
			'data' => [
				'object' => [
					'id' => 're_async_fail_1',
					'payment_intent' => 'pi_async_1',
					'status' => 'failed',
					'failure_reason' => 'expired_or_canceled_card',
					'amount' => 2000,
					'currency' => 'usd',
					'metadata' => ['tx_hash' => str_repeat('a', 64)],
				],
			],
		]);
		$failEvt = $gateway->verifyAndParseWebhook($failRefBody, [
			'Stripe-Signature' => StripeSignatureVerifier::sign($failRefBody, $whSecret, time()),
		], $cfg);
		expect($failEvt->transactionExternalReference)->toBe('re_async_fail_1')
			->and($failEvt->transactionHash)->toBeNull()
			->and($failEvt->newStatus)->toBe(TransactionStatus::Failed)
			->and($failEvt->refund)->toBeNull();

		// 4. createSubscription with setup_fee_product_id uses add_invoice_items[].price_data.product (never product_data)
		$transport->pushJson(200, ['id' => 'sub_prod_setup', 'customer' => 'cus_1', 'status' => 'active']);
		$gateway->createSubscription([
			'customer_id' => 'cus_1',
			'plan_ref' => 'price_monthly_1',
			'currency' => 'USD',
			'setup_fee_minor' => 1500,
			'setup_fee_product_id' => 'prod_setup_1',
		], $cfg);
		$lastReq = $transport->requests[count($transport->requests) - 1]['parsedBody'];
		expect($lastReq['add_invoice_items'][0]['price_data']['product'] ?? '')->toBe('prod_setup_1')
			->and(isset($lastReq['add_invoice_items'][0]['price_data']['product_data']))->toBeFalse();
	});

	it('enforces integer 3-decimal rounding, webhook byte limits, URL scheme guards, and Stripe ID validation', function (): void {
		$transport = new FakeStripeHttpTransport();
		$gateway = new StripeGateway($transport);
		$config = [
			'secret_key' => 'sk_test_hardening_1',
			'webhook_secret' => 'whsec_hardening_1',
		];

		// 1. Exact integer rounding for 3-decimal currencies (KWD must end in 0 for Stripe)
		expect($gateway->toStripeMinorAmount(Money::fromMinor(1234, 'KWD', 3)))->toBe(1230)
			->and($gateway->toStripeMinorAmount(Money::fromMinor(1235, 'KWD', 3)))->toBe(1240)
			->and($gateway->toStripeMinorAmount(Money::fromMinor(-1234, 'KWD', 3)))->toBe(-1230)
			->and($gateway->toStripeMinorAmount(Money::fromMinor(-1235, 'KWD', 3)))->toBe(-1240)
			->and($gateway->toStripeMinorAmount(Money::fromMinor(1250, 'KWD', 3)))->toBe(1250);

		// 2. Reject oversized webhook raw bodies (> 2 MiB) before HMAC/JSON decode
		$oversizedBody = str_repeat('a', 2_097_153);
		expect(fn () => $gateway->verifyAndParseWebhook(
			$oversizedBody,
			['Stripe-Signature' => 't=' . time() . ',v1=' . str_repeat('0', 64)],
			$config
		))->toThrow(WireException::class);

		// 3. Reject protocol-relative and non-http(s) URLs in Hosted Checkout
		expect(fn () => $gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(1000, 'USD'),
			returnUrl: '//evil.example/return',
			metadata: ['checkout_mode' => 'hosted'],
		), $config))->toThrow(WireException::class);

		expect(fn () => $gateway->purchase(new PaymentIntentRequest(
			amount: Money::fromMinor(1000, 'USD'),
			returnUrl: 'https://shop.example.com/return',
			cancelUrl: 'javascript:alert(1)',
			metadata: ['checkout_mode' => 'hosted'],
		), $config))->toThrow(WireException::class);

		// 4. Reject invalid pi_ sourceTransactionRef in createTransfer()
		expect(fn () => $gateway->createTransfer(
			'acct_valid_1',
			Money::fromMinor(1000, 'USD'),
			'pi_bad/../customers',
			$config
		))->toThrow(WireException::class);

		// 5. Reject control characters in secret_key
		expect(fn () => $gateway->purchase(
			new PaymentIntentRequest(Money::fromMinor(1000, 'USD')),
			['secret_key' => "sk_test_bad\r\nX-Injected: 1"]
		))->toThrow(WireException::class);

		// 6. Safely handle array-shaped query params in completeReturn() without PHP warnings
		$transport->pushJson(200, [
			'id' => 'pi_arr_1',
			'status' => 'succeeded',
			'amount' => 1000,
			'amount_received' => 1000,
			'currency' => 'usd',
		]);
		$tx = TransactionRecord::fromRow([
			'id' => 'tx-arr-1',
			'hash' => str_repeat('a', 64),
			'type' => 'purchase',
			'status' => 'redirect',
			'amount_minor' => 1000,
			'currency' => 'USD',
			'external_reference' => 'pi_arr_1',
		]);
		$outcome = $gateway->completeReturn($tx, ['session_id' => ['nested'], 'payment_intent' => ['nested']], $config);
		expect($outcome->status)->toBe(TransactionStatus::Success);
	});
});
