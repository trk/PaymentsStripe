<?php

declare(strict_types=1);

namespace ProcessWire;

use Totoglu\Payments\Service\DriverRegistry;
use Totoglu\PaymentsStripe\StripeGateway;

class PaymentsStripe extends WireData implements Module
{
	private bool $driverHookRegistered = false;

	private ?StripeGateway $gatewayInstance = null;

	public function __construct()
	{
		parent::__construct();
		if ($this->wire() !== null) {
			$this->registerNamespace();
		}
	}

	public function wired(): void
	{
		parent::wired();
		$this->registerNamespace();
	}

	public function init(): void
	{
		$this->registerNamespace();
		if ($this->driverHookRegistered) {
			return;
		}
		$this->driverHookRegistered = true;

		$this->addHookAfter('Payments::registerDrivers', function (HookEvent $event): void {
			$registry = $event->arguments(0);
			if ($registry instanceof DriverRegistry) {
				$registry->registerDriver($this->gateway());
			}
		});
	}

	/**
	 * Lazily instantiate and wire the Stripe payment gateway driver.
	 */
	public function gateway(): StripeGateway
	{
		if ($this->gatewayInstance === null) {
			$this->registerNamespace();
			$gateway = new StripeGateway();
			$this->wire($gateway);
			$this->gatewayInstance = $gateway;
		}

		return $this->gatewayInstance;
	}

	private function registerNamespace(): void
	{
		$this->wire()->classLoader->addNamespace('Totoglu\\PaymentsStripe', __DIR__ . '/src/');
	}
}
