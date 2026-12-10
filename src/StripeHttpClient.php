<?php

declare(strict_types=1);

namespace Totoglu\PaymentsStripe;

use ProcessWire\WireException;
use Totoglu\Payments\Contract\HttpTransportInterface;

/**
 * Stripe REST v1 HTTP client executing `application/x-www-form-urlencoded` requests with
 * Bearer authentication and `Idempotency-Key` support over `HttpTransportInterface`.
 */
final class StripeHttpClient
{
	public const string DEFAULT_BASE_URL = 'https://api.stripe.com/v1';

	public function __construct(
		private readonly HttpTransportInterface $transport,
		private readonly int $timeoutSeconds = 20,
	) {
	}

	/**
	 * Execute a GET request against the Stripe REST v1 API.
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @param array<string|int, mixed> $query
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function get(string $path, array $gatewayConfig, array $query = []): array
	{
		return $this->request('GET', $path, $gatewayConfig, $query);
	}

	/**
	 * Execute a POST request against the Stripe REST v1 API.
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @param array<string|int, mixed> $params
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function post(
		string $path,
		array $gatewayConfig,
		array $params = [],
		string $idempotencyKey = '',
	): array {
		return $this->request('POST', $path, $gatewayConfig, $params, $idempotencyKey);
	}

	/**
	 * Execute a DELETE request against the Stripe REST v1 API.
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @param array<string|int, mixed> $params
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function delete(string $path, array $gatewayConfig, array $params = []): array
	{
		return $this->request('DELETE', $path, $gatewayConfig, $params);
	}

	/**
	 * Execute a Stripe REST v1 HTTP request and decode the JSON object response.
	 *
	 * @param array<string, mixed> $gatewayConfig
	 * @param array<string|int, mixed> $params
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	public function request(
		string $method,
		string $path,
		array $gatewayConfig,
		array $params = [],
		string $idempotencyKey = '',
	): array {
		$secretKey = $this->resolveSecretKey($gatewayConfig);
		$baseUrl = $this->resolveBaseUrl($gatewayConfig);
		$normMethod = strtoupper(trim($method));

		$url = $baseUrl . '/' . ltrim($path, '/');
		$body = '';

		$headers = [
			'Authorization' => 'Bearer ' . $secretKey,
			'Accept' => 'application/json',
		];

		if ($normMethod === 'GET') {
			if ($params !== []) {
				$query = self::encodeFormParams($params);
				if ($query !== '') {
					$url .= (str_contains($url, '?') ? '&' : '?') . $query;
				}
			}
		} else {
			$headers['Content-Type'] = 'application/x-www-form-urlencoded';
			if ($params !== []) {
				$body = self::encodeFormParams($params);
			}
			$cleanIdemp = trim($idempotencyKey);
			if ($normMethod === 'POST' && $cleanIdemp !== '') {
				$headers['Idempotency-Key'] = substr($cleanIdemp, 0, 255);
			}
		}

		try {
			$response = $this->transport->request($normMethod, $url, $headers, $body, $this->timeoutSeconds);
		} catch (\Throwable $e) {
			if ($e instanceof WireException) {
				throw new WireException(self::scrubSecrets($e->getMessage(), $secretKey), (int) $e->getCode(), $e);
			}
			throw new WireException('Stripe HTTP transport failure: ' . self::scrubSecrets($e->getMessage(), $secretKey), 0, $e);
		}

		$decoded = $this->decodeResponse($response->body, $response->isSuccess());

		if (!$response->isSuccess()) {
			$errObj = is_array($decoded['error'] ?? null) ? $decoded['error'] : [];
			$errCode = trim((string) ($errObj['code'] ?? ($errObj['type'] ?? '')));
			$errMsg = self::scrubSecrets(trim((string) ($errObj['message'] ?? '')), $secretKey);
			$declineCode = trim((string) ($errObj['decline_code'] ?? ''));

			if ($errMsg !== '') {
				$prefix = $errCode !== '' ? "Stripe API error [{$errCode}]" : 'Stripe API error';
				if ($declineCode !== '') {
					$prefix .= " ({$declineCode})";
				}
				throw new WireException("{$prefix}: {$errMsg}");
			}

			throw new WireException("Stripe API request failed with HTTP status {$response->statusCode}.");
		}

		return $decoded;
	}

	private static function scrubSecrets(string $message, string $secretKey): string
	{
		$scrubbed = $message;
		if ($secretKey !== '') {
			$scrubbed = str_replace($secretKey, '[REDACTED]', $scrubbed);
		}
		$replaced = preg_replace(
			'/(?:Bearer\s+\S+|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]+|\bwhsec_[A-Za-z0-9_]+)/i',
			'[REDACTED]',
			$scrubbed
		);

		return is_string($replaced) ? $replaced : $scrubbed;
	}

	/**
	 * Encode nested parameters as RFC 3986 form-urlencoded payload with Stripe boolean semantics.
	 *
	 * @param array<string|int, mixed> $params
	 */
	public static function encodeFormParams(array $params): string
	{
		$normalized = self::normalizeFormArray($params);
		if ($normalized === []) {
			return '';
		}

		return http_build_query($normalized, '', '&', PHP_QUERY_RFC3986);
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function resolveSecretKey(array $gatewayConfig): string
	{
		$secretKey = is_scalar($gatewayConfig['secret_key'] ?? null) ? trim((string) $gatewayConfig['secret_key']) : '';
		if ($secretKey === '' || preg_match('/[\x00-\x1F\x7F]/', $secretKey) === 1) {
			throw new WireException('Stripe gateway secret_key is not configured or contains invalid characters.');
		}

		return $secretKey;
	}

	/**
	 * @param array<string, mixed> $gatewayConfig
	 * @throws WireException
	 */
	private function resolveBaseUrl(array $gatewayConfig): string
	{
		$raw = trim((string) ($gatewayConfig['api_base_url'] ?? ''));
		$base = $raw !== '' ? rtrim($raw, '/') : self::DEFAULT_BASE_URL;

		if ($base === '' || preg_match('/[\x00-\x1F\x7F]/', $base) === 1) {
			throw new WireException('Stripe api_base_url contains invalid characters.');
		}

		$parts = parse_url($base);
		$host = is_array($parts) ? strtolower(trim((string) ($parts['host'] ?? ''))) : '';
		$isValidHostname = preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $host) === 1;
		$isStripeHost = $isValidHostname && ($host === 'stripe.com' || str_ends_with($host, '.stripe.com'));
		if (
			!is_array($parts)
			|| strtolower((string) ($parts['scheme'] ?? '')) !== 'https'
			|| !$isStripeHost
			|| isset($parts['user'])
			|| isset($parts['pass'])
			|| isset($parts['query'])
			|| isset($parts['fragment'])
			|| (isset($parts['port']) && (int) $parts['port'] !== 443)
		) {
			throw new WireException('Stripe api_base_url must be a valid https:// URL hosted on stripe.com without embedded credentials.');
		}

		return $base;
	}

	/**
	 * @return array<string, mixed>
	 * @throws WireException
	 */
	private function decodeResponse(string $rawBody, bool $strict): array
	{
		if (trim($rawBody) === '') {
			return [];
		}

		try {
			$decoded = json_decode($rawBody, true, 64, JSON_THROW_ON_ERROR);
		} catch (\JsonException $e) {
			if ($strict) {
				throw new WireException('Invalid JSON payload received from Stripe API: ' . $e->getMessage(), 0, $e);
			}

			return [];
		}

		if (!is_array($decoded)) {
			if ($strict) {
				throw new WireException('Stripe API response JSON must decode to an object.');
			}

			return [];
		}

		/** @var array<string, mixed> $decoded */
		return $decoded;
	}

	/**
	 * @param array<string|int, mixed> $input
	 * @return array<string|int, mixed>
	 */
	private static function normalizeFormArray(array $input): array
	{
		$out = [];
		foreach ($input as $key => $value) {
			if ($value === null) {
				continue;
			}
			if (is_bool($value)) {
				$out[$key] = $value ? 'true' : 'false';
			} elseif (is_array($value)) {
				$nested = self::normalizeFormArray($value);
				if ($nested !== []) {
					$out[$key] = $nested;
				}
			} elseif (is_int($value) || is_float($value) || is_string($value)) {
				$out[$key] = (string) $value;
			}
		}

		return $out;
	}
}
