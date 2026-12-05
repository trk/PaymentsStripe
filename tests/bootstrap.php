<?php // __(file-not-translatable)

declare(strict_types=1);

namespace ProcessWire;

$projectRoot = dirname(__DIR__, 4);
if (is_file($projectRoot . '/vendor/autoload.php')) {
	require_once $projectRoot . '/vendor/autoload.php';
}

$paymentsBootstrap = dirname(__DIR__, 2) . '/Payments/tests/bootstrap.php';
if (is_file($paymentsBootstrap)) {
	require_once $paymentsBootstrap;
}

$bootstrapPw = ProcessWire::getCurrentInstance();
if ($bootstrapPw instanceof ProcessWire) {
	$loader = $bootstrapPw->classLoader;
	$loader->addNamespace('Totoglu\\PaymentsStripe', dirname(__DIR__) . '/src/');

	$stripeModuleFile = dirname(__DIR__) . '/PaymentsStripe.module.php';
	if (is_file($stripeModuleFile)) {
		require_once $stripeModuleFile;
	}
}

/**
 * Boot Payments and PaymentsStripe for Pest unit and feature tests.
 */
function bootPaymentsStripeForTesting(): Payments
{
	$pw = ProcessWire::getCurrentInstance();
	if (!$pw instanceof ProcessWire) {
		throw new \RuntimeException('ProcessWire instance is not booted.');
	}

	$payments = bootPaymentsForTesting();
	$modules = $pw->modules;

	if (!$modules->isInstalled('PaymentsStripe')) {
		$modules->refresh();
		$modules->install('PaymentsStripe');
	}

	$stripe = $modules->get('PaymentsStripe');
	if (!$stripe instanceof PaymentsStripe) {
		$stripe = new PaymentsStripe();
		$pw->wire($stripe);
		$stripe->wired();
		$modules->set('PaymentsStripe', $stripe);
	}

	$stripe->init();
	$payments->drivers()->reset();

	return $payments;
}
