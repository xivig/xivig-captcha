<?php

declare(strict_types=1);

namespace Aegis\Captcha\Tests;

use Aegis\Captcha\Challenge\ImageChallenge;
use Aegis\Captcha\Crypto\SealedToken;
use Aegis\Captcha\Storage\MemoryNonceStorage;
use PHPUnit\Framework\TestCase;

final class ImageChallengeTest extends TestCase
{
    private const SECRET = 'image-captcha-test-secret-key-32-chars!!';

    public function testGeneratesImageWithoutLeakingAnswer(): void
    {
        $storage = new MemoryNonceStorage();
        $challenge = new ImageChallenge(self::SECRET, $storage);

        $result = $challenge->generate(length: 5, width: 220, height: 70);

        $this->assertArrayHasKey('challenge_id', $result);
        $this->assertArrayHasKey('image', $result);
        $this->assertArrayHasKey('token', $result);
        $this->assertSame(5, $result['length']);
        $this->assertSame(220, $result['width']);
        $this->assertSame(70, $result['height']);

        $this->assertArrayNotHasKey('code', $result);
        $this->assertArrayNotHasKey('answer', $result);
        $this->assertArrayNotHasKey('c', $result);

        $this->assertTrue(
            str_starts_with($result['image'], 'data:image/png;base64,')
            || str_starts_with($result['image'], 'data:image/svg+xml;base64,')
        );

        // Token must be opaque AES-256-GCM ciphertext, not readable JSON
        $decodedRaw = base64_decode(strtr($result['token'], '-_', '+/'), true);
        $this->assertNotFalse($decodedRaw);
        $this->assertNull(json_decode($decodedRaw, true));
    }

    public function testVerifiesCaseInsensitivelyAndEnforcesSingleUse(): void
    {
        $storage = new MemoryNonceStorage();
        $challenge = new ImageChallenge(self::SECRET, $storage);

        $generated = $challenge->generate(length: 6);
        $code = self::decryptCodeForTest($generated['token'], self::SECRET);
        $this->assertSame(6, strlen($code));

        // Case-insensitive + surrounding whitespace
        $this->assertTrue($challenge->verify($generated['token'], ' ' . strtolower($code) . ' '));

        // Single-use replay must fail
        $this->assertFalse($challenge->verify($generated['token'], $code));
    }

    public function testWrongCodeConsumesNonceAndTamperedTokenFails(): void
    {
        $storage = new MemoryNonceStorage();
        $challenge = new ImageChallenge(self::SECRET, $storage);

        $generated = $challenge->generate(length: 5);
        $code = self::decryptCodeForTest($generated['token'], self::SECRET);

        // Wrong code must fail and consume the nonce (prevents brute-forcing a token)
        $this->assertFalse($challenge->verify($generated['token'], 'ZZZZZ'));
        $this->assertFalse($challenge->verify($generated['token'], $code));

        // Tampered token must fail
        $generated2 = $challenge->generate(length: 5);
        $code2 = self::decryptCodeForTest($generated2['token'], self::SECRET);
        $tampered = $generated2['token'];
        $tampered[15] = $tampered[15] === 'A' ? 'B' : 'A';
        $this->assertFalse($challenge->verify($tampered, $code2));

        // Expired token must fail
        $generated3 = $challenge->generate(length: 5);
        $code3 = self::decryptCodeForTest($generated3['token'], self::SECRET);
        $this->assertFalse($challenge->verify($generated3['token'], $code3, maxAgeSeconds: -1));
    }

    public static function decryptCodeForTest(string $token, string $secret): string
    {
        $data = SealedToken::unseal($token, $secret, 'xivig-aegis-image-v1', 'XIVIG-AEGIS-IMAGE-V1');
        return (string)($data['c'] ?? '');
    }
}
