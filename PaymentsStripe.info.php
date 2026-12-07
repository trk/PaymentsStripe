<?php

declare(strict_types=1);

namespace ProcessWire;

return [
	'title' => 'Payments — Stripe Driver',
	'version' => 11,
	'summary' => 'Stripe REST v1 payment gateway driver for Payments supporting PaymentIntents, Checkout Sessions, saved PaymentMethods, Subscriptions, Customer Portal, and HMAC-SHA256 webhooks.',
	'author' => 'İskender Totoğlu',
	'href' => 'https://github.com/trk/PaymentsStripe',
	'icon' => 'credit-card',
	'autoload' => false,
	'singular' => true,
	'permanent' => false,
	'paymentsDriver' => true,
	'requires' => [
		'PHP>=8.4',
		'ProcessWire>=3.0.271',
		'Payments',
	],
];
