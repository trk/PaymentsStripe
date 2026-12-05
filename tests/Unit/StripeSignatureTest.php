<?php // __(file-not-translatable)

declare(strict_types=1);

require_once dirname(__DIR__) . '/bootstrap.php';

use ProcessWire\WireException;
use Totoglu\PaymentsStripe\StripeSignatureVerifier;

describe('StripeSignatureVerifier', function (): void {
	it('verifies valid t=...,v1=... HMAC-SHA256 headers within tolerance', function (): void {
		$now = 1_750_000_300;
		$verifier = new StripeSignatureVerifier(static fn (): int => $now);
		$secret = 'whsec_test_secret_123456';
		$body = '{"id":"evt_1","type":"payment_intent.succeeded"}';

		$header = StripeSignatureVerifier::sign($body, $secret, $now - 300);
		$verifier->verify($body, $header, $secret, 300);

		$futureBoundaryHeader = StripeSignatureVerifier::sign($body, $secret, $now + 300);
		$verifier->verify($body, $futureBoundaryHeader, $secret, 300);

		expect(true)->toBeTrue();
	});

	it('supports secret rotation with multiple v1 signatures and whitespace', function (): void {
		$now = 1_750_000_000;
		$verifier = new StripeSignatureVerifier(static fn (): int => $now);
		$activeSecret = 'whsec_current_key';
		$body = '{"id":"evt_rot","type":"invoice.paid"}';

		$badSig = hash_hmac('sha256', $now . '.' . $body, 'whsec_old_key');
		$goodSig = hash_hmac('sha256', $now . '.' . $body, $activeSecret);
		$header = "t={$now}, v0=ignored_legacy_sig, v1={$badSig}, v1={$goodSig}";

		$verifier->verify($body, $header, $activeSecret, 300);
		expect(true)->toBeTrue();
	});

	it('rejects expired or future-skewed timestamps outside configured tolerance', function (): void {
		$now = 1_750_000_500;
		$verifier = new StripeSignatureVerifier(static fn (): int => $now);
		$secret = 'whsec_replay_guard';
		$body = '{"id":"evt_old","type":"charge.refunded"}';

		$expiredHeader = StripeSignatureVerifier::sign($body, $secret, $now - 301);
		expect(fn () => $verifier->verify($body, $expiredHeader, $secret, 300))
			->toThrow(WireException::class);

		$futureHeader = StripeSignatureVerifier::sign($body, $secret, $now + 301);
		expect(fn () => $verifier->verify($body, $futureHeader, $secret, 300))
			->toThrow(WireException::class);

		// Passing toleranceSeconds = 0 falls back to default 300s replay protection (never disables replay checks)
		expect(fn () => $verifier->verify($body, $expiredHeader, $secret, 0))
			->toThrow(WireException::class);

		// Multi-secret rotation accepts a list of active secrets
		$freshHeader = StripeSignatureVerifier::sign($body, $secret, $now);
		$verifier->verify($body, $freshHeader, ['whsec_old_rotated', $secret], 300);
		expect(true)->toBeTrue();
	});

	it('rejects missing secrets, malformed headers, wrong signatures, and tampered bodies', function (): void {
		$now = 1_750_000_000;
		$verifier = new StripeSignatureVerifier(static fn (): int => $now);
		$secret = 'whsec_strict_test';
		$body = '{"id":"evt_tamper","type":"payment_intent.succeeded","data":{"object":{"amount":1000}}}';
		$validHeader = StripeSignatureVerifier::sign($body, $secret, $now);

		expect(fn () => $verifier->verify($body, $validHeader, '', 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body, '', $secret, 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body, 'v1=' . str_repeat('a', 64), $secret, 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body, "t={$now},v0=abc", $secret, 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body, "t=notanumber,v1=abc", $secret, 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body, "t={$now},t=" . ($now + 1) . ',v1=abc', $secret, 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body, $validHeader, 'whsec_wrong_secret', 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body . ' ', $validHeader, $secret, 300))
			->toThrow(WireException::class);
		expect(fn () => $verifier->verify($body, $validHeader, $secret, -1))
			->toThrow(WireException::class);
	});
});
