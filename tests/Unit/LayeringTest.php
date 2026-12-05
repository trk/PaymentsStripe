<?php // __(file-not-translatable)

declare(strict_types=1);

require_once dirname(__DIR__) . '/bootstrap.php';

describe('PaymentsStripe architecture and layering invariants', function (): void {
	it('contains zero prohibited third-party brand analogies across code and docs', function (): void {
		$root = dirname(__DIR__, 2);
		$forbidden = [
			'YOOtheme', 'Craft', 'SEOmatic', 'Retour', 'Verbb', 'Formie', 'Directus',
			'Sulu', 'Statamic', 'Filament', 'Strapi', 'WordPress',
			'ACF', 'Shopify', 'Laravel', 'Eloquent', 'Artisan', 'Blade', 'Lucide',
			'Tabler', 'shadcn', 'Figma', 'Iconify', 'TODO', 'FIXME', 'TBD',
		];

		$iter = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)
		);

		$violations = [];
		foreach ($iter as $file) {
			if (!$file instanceof SplFileInfo || !$file->isFile()) {
				continue;
			}
			$path = str_replace('\\', '/', $file->getPathname());
			if (
				str_contains($path, '/vendor/')
				|| str_contains($path, '/node_modules/')
				|| str_contains($path, '/tests/Unit/LayeringTest.php')
			) {
				continue;
			}
			$ext = strtolower($file->getExtension());
			if (!in_array($ext, ['php', 'md', 'json', 'neon'], true)) {
				continue;
			}
			$content = file_get_contents($path);
			if (!is_string($content)) {
				continue;
			}
			foreach ($forbidden as $term) {
				if (preg_match('/\b' . preg_quote($term, '/') . '\b/i', $content) === 1) {
					$violations[] = basename($path) . ':' . $term;
				}
			}
		}

		expect($violations)->toBe([]);
	});

	it('prevents sibling module or competing gateway brand leakage', function (): void {
		$root = dirname(__DIR__, 2);
		$multiWordSiblings = [
			'PaymentsIyzico', 'PaymentsPaddle',
			'ProcessCommerce', 'ProcessCharter', 'ProcessTour', 'ProcessCampaign',
			'ProcessAccount', 'ProcessHeadless', 'ProcessBlocks', 'ProcessForms',
			'ProcessNavigation', 'ProcessSeo', 'ProcessAi', 'ProcessContacts',
			'ProcessCurrency', 'ProcessPackages', 'ProcessEntries',
		];
		$singleWordSiblings = [
			'Commerce', 'Charter', 'Tour', 'Campaign', 'Account', 'Headless',
			'Blocks', 'Forms', 'Navigation', 'Seo', 'Ai', 'Contacts',
			'Packages', 'Entries', 'React', 'Inertia',
		];
		$forbiddenBrands = [
			'Paddle', 'Iyzico', 'PayPal', 'Braintree', 'Adyen', 'Klarna', 'Mollie',
		];

		$iter = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)
		);

		$leaks = [];
		foreach ($iter as $file) {
			if (!$file instanceof SplFileInfo || !$file->isFile()) {
				continue;
			}
			$path = str_replace('\\', '/', $file->getPathname());
			if (
				str_contains($path, '/vendor/')
				|| str_contains($path, '/node_modules/')
				|| str_contains($path, '/tests/Unit/LayeringTest.php')
			) {
				continue;
			}
			$ext = strtolower($file->getExtension());
			if (!in_array($ext, ['php', 'md', 'json'], true)) {
				continue;
			}
			$content = (string) file_get_contents($path);
			if ($ext === 'php' && !str_contains($path, '/tests/')) {
				foreach ($multiWordSiblings as $mod) {
					if (preg_match('/\b' . preg_quote($mod, '/') . '\b/', $content) === 1) {
						$leaks[] = basename($path) . ' -> ' . $mod;
					}
				}
				foreach ($singleWordSiblings as $mod) {
					$quoted = preg_quote($mod, '/');
					$structuralPattern = '/(?:'
						. 'Totoglu\\\\{1,2}' . $quoted . '\b'
						. '|ProcessWire\\\\' . $quoted . '\b'
						. '|\b(?:new|extends|implements|instanceof)\s+' . $quoted . '\b'
						. '|\b' . $quoted . '::'
						. '|->(?:get|getModule|isInstalled|getModuleInfo|getModuleInfoVerbose|getConfig|getModuleID)\(\s*[\'"]' . $quoted . '[\'"]'
						. '|\b' . $quoted . '\.module\.php'
						. '|\/' . $quoted . '\/'
						. ')/';
					if (preg_match($structuralPattern, $content) === 1) {
						$leaks[] = basename($path) . ' -> ' . $mod;
					}
				}
			}
			foreach ($forbiddenBrands as $brand) {
				if (preg_match('/\b' . preg_quote($brand, '/') . '\b/i', $content) === 1) {
					$leaks[] = basename($path) . ' -> ' . $brand;
				}
			}
		}

		expect($leaks)->toBe([]);
	});

	it('keeps PaymentsStripe.info.php pure, lazy, and flagged as paymentsDriver', function (): void {
		$infoPath = dirname(__DIR__, 2) . '/PaymentsStripe.info.php';
		expect(is_file($infoPath))->toBeTrue();
		$src = (string) file_get_contents($infoPath);
		expect(str_contains($src, 'Totoglu'))->toBeFalse();
		expect(str_contains($src, '::'))->toBeFalse();

		$info = require $infoPath;
		expect($info['autoload'])->toBeFalse()
			->and($info['singular'])->toBeTrue()
			->and($info['paymentsDriver'])->toBeTrue()
			->and($info['requires'])->toContain('Payments');
	});

	it('enforces canonical composer manifest and zero legacy route/package tokens', function (): void {
		$root = dirname(__DIR__, 2);
		/** @var array{name?: string, require?: array<string, string>} $composer */
		$composer = json_decode((string) file_get_contents($root . '/composer.json'), true, 16, JSON_THROW_ON_ERROR);

		expect($composer['name'] ?? '')->toBe('trk/processwire-payments-stripe')
			->and($composer['require'] ?? [])->toHaveKey('trk/processwire-payments');

		$targets = [
			$root . '/PaymentsStripe.module.php',
			$root . '/composer.json',
			$root . '/README.md',
			$root . '/API.md',
			$root . '/AGENTS.md',
		];
		foreach (['src', 'docs'] as $subDir) {
			$dirPath = $root . '/' . $subDir;
			if (!is_dir($dirPath)) {
				continue;
			}
			$iter = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator($dirPath, FilesystemIterator::SKIP_DOTS)
			);
			foreach ($iter as $file) {
				if ($file instanceof SplFileInfo && $file->isFile() && in_array(strtolower($file->getExtension()), ['php', 'md'], true)) {
					$targets[] = $file->getPathname();
				}
			}
		}

		$hits = [];
		foreach ($targets as $target) {
			if (!is_file($target)) {
				continue;
			}
			$content = (string) file_get_contents($target);
			if (preg_match('/\/_wp\/|\/_wc\/|\/_commerce\/|\/_charter\/|processpayments|for\s+ProcessPayments/i', $content, $m) === 1) {
				$hits[] = basename($target) . ':' . $m[0];
			}
		}

		expect($hits)->toBe([]);
	});

	it('enforces strict types, direct transport usage, and non-translatable test headers', function (): void {
		$root = dirname(__DIR__, 2);
		$phpFiles = [
			$root . '/PaymentsStripe.module.php',
			$root . '/src/StripeGateway.php',
			$root . '/src/StripeHttpClient.php',
			$root . '/src/StripeSignatureVerifier.php',
		];

		foreach ($phpFiles as $file) {
			$src = (string) file_get_contents($file);
			expect(str_contains($src, 'declare(strict_types=1);'))->toBeTrue();
			expect(str_contains($src, 'curl_init('))->toBeFalse();
			expect(str_contains($src, 'var_dump('))->toBeFalse();
			expect(str_contains($src, 'print_r('))->toBeFalse();
			expect(str_contains($src, 'Totoglu\\React\\'))->toBeFalse();
			expect(str_contains($src, 'Totoglu\\Inertia\\'))->toBeFalse();
			expect(str_contains($src, 'Totoglu\\Entries\\'))->toBeFalse();
		}

		$testIter = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($root . '/tests', FilesystemIterator::SKIP_DOTS)
		);
		foreach ($testIter as $testFile) {
			if (!$testFile instanceof SplFileInfo || !$testFile->isFile() || $testFile->getExtension() !== 'php') {
				continue;
			}
			$firstLine = strtok((string) file_get_contents($testFile->getPathname()), "\r\n");
			expect($firstLine)->toBe('<?php // __(file-not-translatable)');
		}
	});
});
