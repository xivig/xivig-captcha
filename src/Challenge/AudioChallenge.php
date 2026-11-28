<?php

declare(strict_types=1);

namespace Aegis\Captcha\Challenge;

use Aegis\Captcha\Crypto\SealedToken;
use Aegis\Captcha\Storage\FileNonceStorage;
use Aegis\Captcha\Storage\NonceStorageInterface;

/**
 * Accessibility-First Auditory Challenge Engine.
 * Never exposes the plain answer in generation output or decodable tokens.
 * Enforces atomic single-use nonce consumption against replay attacks.
 */
final class AudioChallenge
{
    private const HKDF_INFO = 'xivig-aegis-audio-v1';
    private const AAD = 'XIVIG-AEGIS-AUDIO-V1';

    public function __construct(
        private readonly string $secretKey,
        private readonly ?NonceStorageInterface $nonceStorage = null
    ) {
    }

    /**
     * Generates a numeric audio challenge.
     * SECURITY: The expected digits are encrypted inside an AES-256-GCM token.
     *
     * @return array{token: string, audio_wav: string}
     */
    public function generate(int $length = 4, string $binding = ''): array
    {
        $length = max(3, min(6, $length));
        $digits = '';
        for ($i = 0; $i < $length; $i++) {
            $digits .= (string)random_int(0, 9);
        }

        $nonce = bin2hex(random_bytes(16));
        $timestamp = time();
        $payload = [
            'd' => $digits,
            'n' => $nonce,
            'ts' => $timestamp,
        ];
        if ($binding !== '') {
            $payload['b'] = hash('sha256', $binding);
        }
        $token = SealedToken::seal($payload, $this->secretKey, self::HKDF_INFO, self::AAD);

        $wavData = $this->synthesizePcmWav($digits);

        return [
            'token' => $token,
            'audio_wav' => 'data:audio/wav;base64,' . base64_encode($wavData),
        ];
    }

    /**
     * Verifies the user's submitted audio answer.
     * Atomically claims the challenge nonce to prevent replay attacks.
     */
    public function verify(
        string $token,
        string $submittedDigits,
        int $maxAgeSeconds = 180,
        string $expectedBinding = ''
    ): bool {
        $data = SealedToken::unseal($token, $this->secretKey, self::HKDF_INFO, self::AAD);
        if ($data === null
            || !isset($data['d'], $data['n'], $data['ts'])
            || !is_string($data['d']) || $data['d'] === ''
            || !is_string($data['n']) || !preg_match('/^[a-f0-9]{32}$/', $data['n'])
            || !is_int($data['ts'])
        ) {
            return false;
        }

        if ($expectedBinding !== '' || isset($data['b'])) {
            if (!isset($data['b']) || !is_string($data['b']) || $expectedBinding === '') {
                return false;
            }
            if (!hash_equals($data['b'], hash('sha256', $expectedBinding))) {
                return false;
            }
        }

        // 1. Verify Expiration
        $age = time() - $data['ts'];
        if ($age < -5 || $age > $maxAgeSeconds) {
            return false;
        }

        // 2. Atomically Claim Nonce (Replay Attack Prevention)
        $storage = $this->nonceStorage ?? new FileNonceStorage();
        if (!$storage->claimNonce($data['n'], $maxAgeSeconds)) {
            return false;
        }

        // 3. Constant-Time Digits Comparison
        $trimmed = trim($submittedDigits);
        return $trimmed !== '' && hash_equals($data['d'], $trimmed);
    }

    /**
     * Generates a multi-harmonic acoustic WAV stream with pitch/timing jitter and shaped noise.
     */
    private function synthesizePcmWav(string $digits): string
    {
        $sampleRate = 8000;
        $pcm = '';

        // Dual-tone base frequencies (Hz) for digits 0-9
        $freqs = [
            '0' => [440, 880], '1' => [494, 741], '2' => [523, 785], '3' => [587, 881], '4' => [659, 989],
            '5' => [698, 1047], '6' => [784, 1176], '7' => [880, 1320], '8' => [988, 1482], '9' => [1046, 1569],
        ];

        $pinkState = 0.0;
        foreach (str_split($digits) as $char) {
            [$f1, $f2] = $freqs[$char] ?? [440, 880];
            $jitter = random_int(-15, 15);
            $freq1 = $f1 + $jitter;
            $freq2 = $f2 + random_int(-20, 20);
            $duration = random_int(30, 42) / 100.0;
            $numSamples = (int)($sampleRate * $duration);

            for ($i = 0; $i < $numSamples; $i++) {
                $t = $i / $sampleRate;
                $envelope = min(1.0, $i / 120.0) * min(1.0, ($numSamples - $i) / 120.0);
                $white = (random_int(-1000, 1000) / 1000.0);
                $pinkState = 0.85 * $pinkState + 0.15 * $white;

                $tone = (sin(2 * M_PI * $freq1 * $t) * 0.65 + sin(2 * M_PI * $freq2 * $t) * 0.35) * $envelope;
                $mixed = (int)max(-32767, min(32767, ($tone * 14500) + ($pinkState * 1200)));
                $pcm .= pack('v', $mixed);
            }

            $pauseSamples = (int)($sampleRate * (random_int(11, 20) / 100.0));
            for ($i = 0; $i < $pauseSamples; $i++) {
                $white = (random_int(-1000, 1000) / 1000.0);
                $pinkState = 0.85 * $pinkState + 0.15 * $white;
                $pcm .= pack('v', (int)($pinkState * 900));
            }
        }

        // Construct 44-byte WAV header
        $dataSize = strlen($pcm);
        $header = 'RIFF' . pack('V', 36 + $dataSize) . 'WAVEfmt '
            . pack('V', 16)         // SubChunk1Size (16 for PCM)
            . pack('v', 1)          // AudioFormat (1 = PCM)
            . pack('v', 1)          // NumChannels (1 = Mono)
            . pack('V', $sampleRate)// SampleRate
            . pack('V', $sampleRate * 2) // ByteRate
            . pack('v', 2)          // BlockAlign (2 bytes per sample)
            . pack('v', 16)         // BitsPerSample (16-bit)
            . 'data' . pack('V', $dataSize);

        return $header . $pcm;
    }
}
