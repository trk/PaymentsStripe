<?php // __(file-not-translatable)

declare(strict_types=1);

$paymentsPhpstanBootstrap = dirname(__DIR__, 2) . '/Payments/tests/phpstan-bootstrap.php';
if (is_file($paymentsPhpstanBootstrap)) {
	require_once $paymentsPhpstanBootstrap;
}

if (isset($classLoader) && $classLoader instanceof \ProcessWire\WireClassLoader) {
	$classLoader->addNamespace('Totoglu\\PaymentsStripe', dirname(__DIR__) . '/src/');
}

$stripeModuleFile = dirname(__DIR__) . '/PaymentsStripe.module.php';
if (is_file($stripeModuleFile) && !class_exists(\ProcessWire\PaymentsStripe::class, false)) {
	require_once $stripeModuleFile;
}
