<?php

declare(strict_types=1);

namespace Totoglu\PaymentsStripe;

use Closure;
use ProcessWire\WireException;

/**
 * Verifies Stripe `Stripe-Signature` (`t=...,v1=...`) webhook headers using HMAC-SHA256,
 * constant-time `hash_equals` comparison, multi-secret rotation support, and replay tolerance.
 */
final class StripeSignatureVerifier
{
	/** @var Closure(): int */
	private readonly Closure $clock;

	/**
	 * @param ?callable(): int $clock Optional wall-clock provider returning Unix seconds for deterministic tests.
	 */
	public function __construct(?callable $clock = null)
	{
		$this->clock = $clock !== null
			? Closure::fromCallable($clock)
			: static fn (): int => time();
	}

	/**
	 * Verify raw webhook payload against a `Stripe-Signature` header and endpoint secret(s).
	 *
	 * @param string|list<string> $secret Single secret, comma-separated secrets, or list of rotated secrets.
	 * @throws WireException When secret, header, timestamp tolerance, or HMAC digest fails verification.
	 */
	public function verify(
		string $rawBody,
		string $signatureHeader,
		string|array $secret,
		int $toleranceSeconds = 300,
	): void {
		$secrets = [];
		if (is_array($secret)) {
			foreach ($secret as $item) {
				$trimmed = trim((string) $item);
				if ($trimmed !== '') {
					$secrets[] = $trimmed;
				}
			}
		} else {
			foreach (explode(',', $secret) as $item) {
				$trimmed = trim($item);
				if ($trimmed !== '') {
					$secrets[] = $trimmed;
				}
			}
		}
		if ($secrets === []) {
			throw new WireException('Stripe webhook signing secret is not configured.');
		}

		$cleanHeader = trim($signatureHeader);
		if ($cleanHeader === '') {
			throw new WireException('Missing Stripe-Signature header.');
		}

		if ($toleranceSeconds < 0) {
			throw new WireException('Stripe webhook timestamp tolerance cannot be negative.');
		}
		$effectiveTolerance = $toleranceSeconds === 0 ? 300 : $toleranceSeconds;

		$timestamp = null;
		/** @var list<string> $v1Signatures */
		$v1Signatures = [];

		foreach (explode(',', $cleanHeader) as $segment) {
			$part = trim($segment);
			if ($part === '' || !str_contains($part, '=')) {
				continue;
			}
			[$key, $value] = explode('=', $part, 2);
			$normKey = trim($key);
			$normVal = trim($value);

			if ($normKey === 't') {
				if (preg_match('/^\d+$/', $normVal) !== 1) {
					throw new WireException('Malformed timestamp in Stripe-Signature header.');
				}
				$parsedTs = (int) $normVal;
				if ($timestamp !== null && $timestamp !== $parsedTs) {
					throw new WireException('Conflicting timestamps in Stripe-Signature header.');
				}
				$timestamp = $parsedTs;
			} elseif ($normKey === 'v1' && $normVal !== '') {
				$v1Signatures[] = strtolower($normVal);
			}
		}

		if ($timestamp === null || $timestamp <= 0) {
			throw new WireException('Stripe-Signature header is missing a valid timestamp.');
		}

		if ($v1Signatures === []) {
			throw new WireException('Stripe-Signature header does not contain a v1 signature.');
		}

		$now = ($this->clock)();
		if (abs($now - $timestamp) > $effectiveTolerance) {
			throw new WireException('Stripe webhook signature timestamp exceeds allowed replay tolerance.');
		}

		$signedPayload = $timestamp . '.' . $rawBody;

		$matched = false;
		foreach ($secrets as $candidateSecret) {
			$expectedHex = hash_hmac('sha256', $signedPayload, $candidateSecret);
			foreach ($v1Signatures as $candidateHex) {
				if (hash_equals($expectedHex, $candidateHex)) {
					$matched = true;
				}
			}
		}

		if (!$matched) {
			throw new WireException('Invalid Stripe webhook signature.');
		}
	}

	/**
	 * Build a valid `Stripe-Signature` header value for a raw JSON body and Unix timestamp.
	 */
	public static function sign(string $rawBody, string $secret, int $timestamp): string
	{
		$signature = hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);

		return 't=' . $timestamp . ',v1=' . $signature;
	}
}
