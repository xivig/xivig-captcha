<?php

declare(strict_types=1);

namespace Aegis\Captcha\Tests;

use Aegis\Captcha\Aegis;
use Aegis\Captcha\Config\AegisConfig;
use Aegis\Captcha\Crypto\ProofOfWork;
use Aegis\Captcha\Crypto\SealedToken;
use Aegis\Captcha\Storage\MemoryNonceStorage;
use PHPUnit\Framework\TestCase;

final class AegisIntegrationTest extends TestCase
{
    private Aegis $aegis;

    protected function setUp(): void
    {
        $config = new AegisConfig(
            secretKey: 'ultra-secret-key-32-chars-long!!',
            powDifficulty: 3
        );
        $storage = new MemoryNonceStorage();
        $this->aegis = new Aegis($config, $storage);
    }

    public function testEndToEndVerificationFlow(): void
    {
        $ip = '10.0.0.5';
        $ua = 'Mozilla/5.0';

        // 1. Server issues challenge
        $challenge = $this->aegis->createChallenge($ip, $ua);
        $this->assertArrayHasKey('token', $challenge);
        $this->assertArrayHasKey('seed', $challenge);

        // 2. Client solves PoW
        $nonce = ProofOfWork::solve($challenge['seed'], $challenge['difficulty']);

        // 3. Client packs payload
        $clientPayload = base64_encode(json_encode([
            'token' => $challenge['token'],
            'powNonce' => $nonce,
            'telemetry' => [
                'webdriver' => false,
                'isAutomated' => false,
                'webglVendor' => 'Apple Inc.',
                'webglRenderer' => 'Apple M2 Pro',
                'canvasFingerprint' => 'valid-canvas-hash-test',
                'screenWidth' => 1728,
                'screenHeight' => 1117,
                'durationMs' => 3200,
                'mouseEvents' => [
                    ['x' => 10, 'y' => 20, 't' => 50],
                    ['x' => 45, 'y' => 60, 't' => 200],
                    ['x' => 90, 'y' => 110, 't' => 600],
                    ['x' => 140, 'y' => 150, 't' => 1200],
                    ['x' => 200, 'y' => 210, 't' => 2000],
                ]
            ]
        ]));

        // 4. Server verifies submission
        $response = $this->aegis->verify($clientPayload, $ip, $ua);

        $this->assertTrue($response->isHuman);
        $this->assertGreaterThanOrEqual(0.70, $response->score);
    }

    public function testImageCaptchaModeEndToEndAndBypassPrevention(): void
    {
        $secret = 'ultra-secret-key-32-chars-long!!';
        $config = new AegisConfig(
            secretKey: $secret,
            mode: AegisConfig::MODE_IMAGE,
            powDifficulty: 2
        );
        $aegis = new Aegis($config, new MemoryNonceStorage());
        $ip = '10.0.0.8';
        $ua = 'Mozilla/5.0';

        $challenge = $aegis->createChallenge($ip, $ua);
        $this->assertSame('image', $challenge['mode']);
        $this->assertTrue($challenge['step_up']);
        $this->assertSame('image', $challenge['challenge_type']);
        $this->assertNotEmpty($challenge['image']);
        $this->assertNotEmpty($challenge['image_token']);

        // Attacker tries to bypass image mode by sending PoW without imageCode/imageToken
        $powNonce = ProofOfWork::solve($challenge['seed'], $challenge['difficulty']);
        $bypassPayload = base64_encode(json_encode([
            'token' => $challenge['token'],
            'powNonce' => $powNonce,
            'telemetry' => ['webdriver' => false, 'durationMs' => 2000],
        ]));
        $bypassRes = $aegis->verify($bypassPayload, $ip, $ua);
        $this->assertFalse($bypassRes->isHuman);
        $this->assertContains('IMAGE_CAPTCHA_REQUIRED', $bypassRes->flags);

        // Legitimate user solves a fresh image challenge
        $challenge2 = $aegis->createChallenge($ip, $ua);
        $code = ImageChallengeTest::decryptCodeForTest($challenge2['image_token'], $secret);
        $validPayload = base64_encode(json_encode([
            'token' => $challenge2['token'],
            'powNonce' => '0',
            'imageToken' => $challenge2['image_token'],
            'imageCode' => strtolower($code),
            'telemetry' => ['webdriver' => false, 'durationMs' => 3500],
        ]));
        $validRes = $aegis->verify($validPayload, $ip, $ua);
        $this->assertTrue($validRes->isHuman);
        $this->assertSame(1.0, $validRes->score);
        $this->assertContains('IMAGE_CAPTCHA_VERIFIED', $validRes->flags);

        // Replay attempt must fail
        $replayRes = $aegis->verify($validPayload, $ip, $ua);
        $this->assertFalse($replayRes->isHuman);

        // Cross-challenge token transplanting (solver farm relay) must fail
        $challengeA = $aegis->createChallenge('10.0.0.10', $ua);
        $challengeB = $aegis->createChallenge('10.0.0.11', $ua);
        $codeB = ImageChallengeTest::decryptCodeForTest($challengeB['image_token'], $secret);
        $transplantedPayload = base64_encode(json_encode([
            'token' => $challengeA['token'],
            'powNonce' => '0',
            'imageToken' => $challengeB['image_token'],
            'imageCode' => $codeB,
            'telemetry' => ['webdriver' => false, 'durationMs' => 3000],
        ]));
        $transplantRes = $aegis->verify($transplantedPayload, '10.0.0.10', $ua);
        $this->assertFalse($transplantRes->isHuman);
        $this->assertContains('IMAGE_CAPTCHA_FAILED', $transplantRes->flags);
    }

    public function testInteractiveModeEndToEndAndBypassPrevention(): void
    {
        $secret = 'ultra-secret-key-32-chars-long!!';
        $config = new AegisConfig(
            secretKey: $secret,
            mode: AegisConfig::MODE_INTERACTIVE,
            powDifficulty: 2
        );
        $aegis = new Aegis($config, new MemoryNonceStorage());
        $ip = '10.0.0.9';
        $ua = 'Mozilla/5.0';

        $challenge = $aegis->createChallenge($ip, $ua);
        $this->assertSame('interactive', $challenge['mode']);
        $this->assertSame('slider', $challenge['challenge_type']);
        $this->assertNotEmpty($challenge['puzzle_token']);

        // PoW-only submission must be rejected in interactive mode
        $powNonce = ProofOfWork::solve($challenge['seed'], $challenge['difficulty']);
        $bypassPayload = base64_encode(json_encode([
            'token' => $challenge['token'],
            'powNonce' => $powNonce,
            'telemetry' => ['webdriver' => false, 'durationMs' => 2000],
        ]));
        $bypassRes = $aegis->verify($bypassPayload, $ip, $ua);
        $this->assertFalse($bypassRes->isHuman);
        $this->assertContains('INTERACTIVE_PUZZLE_REQUIRED', $bypassRes->flags);

        // Solve fresh slider challenge
        $challenge2 = $aegis->createChallenge($ip, $ua);
        $sliderData = SealedToken::unseal($challenge2['puzzle_token'], $secret, 'xivig-aegis-slider-v1', 'XIVIG-AEGIS-SLIDER-V1');
        $targetX = (int)$sliderData['x'];

        $validPayload = base64_encode(json_encode([
            'token' => $challenge2['token'],
            'powNonce' => '0',
            'puzzleToken' => $challenge2['puzzle_token'],
            'sliderX' => $targetX,
            'telemetry' => ['webdriver' => false, 'durationMs' => 2500],
        ]));
        $validRes = $aegis->verify($validPayload, $ip, $ua);
        $this->assertTrue($validRes->isHuman);
        $this->assertContains('INTERACTIVE_PUZZLE_VERIFIED', $validRes->flags);
    }
}
