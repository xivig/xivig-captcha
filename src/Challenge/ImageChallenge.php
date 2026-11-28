<?php

declare(strict_types=1);

namespace Aegis\Captcha\Challenge;

use Aegis\Captcha\Crypto\SealedToken;
use Aegis\Captcha\Storage\FileNonceStorage;
use Aegis\Captcha\Storage\NonceStorageInterface;
use RuntimeException;

/**
 * Hardened Visual Image CAPTCHA Engine.
 * Renders distorted character challenges via PHP GD (with SVG fallback),
 * seals expected answers inside AES-256-GCM tokens (zero plaintext leakage),
 * and enforces atomic single-use nonce consumption against replay attacks.
 */
final class ImageChallenge
{
    private const CHARSET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
    private const HKDF_INFO = 'xivig-aegis-image-v1';
    private const AAD = 'XIVIG-AEGIS-IMAGE-V1';

    private const DEFAULT_LENGTH = 5;
    private const MIN_LENGTH = 4;
    private const MAX_LENGTH = 8;
    private const DEFAULT_WIDTH = 220;
    private const DEFAULT_HEIGHT = 70;

    public function __construct(
        private readonly string $secretKey,
        private readonly ?NonceStorageInterface $nonceStorage = null
    ) {
    }

    /**
     * Generates a distorted text image challenge and an encrypted sealed token.
     * SECURITY: The expected code is NEVER returned in plaintext or readable from the token.
     *
     * @return array{
     *     challenge_id: string,
     *     image: string,
     *     token: string,
     *     width: int,
     *     height: int,
     *     length: int
     * }
     */
    public function generate(
        int $length = self::DEFAULT_LENGTH,
        int $width = self::DEFAULT_WIDTH,
        int $height = self::DEFAULT_HEIGHT,
        ?string $fontPath = null,
        string $binding = ''
    ): array {
        $length = max(self::MIN_LENGTH, min(self::MAX_LENGTH, $length));
        $width = max(140, min(480, $width));
        $height = max(48, min(160, $height));

        $charsetLen = strlen(self::CHARSET);
        $code = '';
        for ($i = 0; $i < $length; $i++) {
            $code .= self::CHARSET[random_int(0, $charsetLen - 1)];
        }

        $nonce = bin2hex(random_bytes(16));
        $timestamp = time();

        $imageDataUri = $this->renderImageDataUri($code, $width, $height, $fontPath);
        $payload = [
            'c' => $code,
            'n' => $nonce,
            'ts' => $timestamp,
        ];
        if ($binding !== '') {
            $payload['b'] = hash('sha256', $binding);
        }
        $token = SealedToken::seal($payload, $this->secretKey, self::HKDF_INFO, self::AAD);

        return [
            'challenge_id' => $nonce,
            'image' => $imageDataUri,
            'token' => $token,
            'width' => $width,
            'height' => $height,
            'length' => $length,
        ];
    }

    /**
     * Verifies the client's submitted CAPTCHA code against the encrypted token.
     * Atomically claims the challenge nonce to prevent replay and brute-force attacks.
     */
    public function verify(
        string $token,
        string $submittedCode,
        int $maxAgeSeconds = 180,
        string $expectedBinding = ''
    ): bool {
        $data = SealedToken::unseal($token, $this->secretKey, self::HKDF_INFO, self::AAD);
        if ($data === null
            || !isset($data['c'], $data['n'], $data['ts'])
            || !is_string($data['c']) || $data['c'] === ''
            || !is_string($data['n']) || !preg_match('/^[a-f0-9]{32}$/', $data['n'])
            || !is_int($data['ts'])
        ) {
            return false;
        }

        // 0. Verify Context Binding (prevents cross-IP / cross-session token transplanting)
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

        // 2. Atomically Claim Nonce (Single-Use Anti-Replay / Anti-Brute-Force)
        $storage = $this->nonceStorage ?? new FileNonceStorage();
        if (!$storage->claimNonce($data['n'], $maxAgeSeconds)) {
            return false;
        }

        // 3. Case-insensitive, whitespace-stripped constant-time comparison
        $normalized = strtoupper((string)preg_replace('/\s+/', '', $submittedCode));
        if ($normalized === '') {
            return false;
        }

        return hash_equals(strtoupper($data['c']), $normalized);
    }

    private function renderImageDataUri(string $code, int $width, int $height, ?string $fontPath): string
    {
        if (function_exists('imagecreatetruecolor')) {
            return 'data:image/png;base64,' . base64_encode(
                $this->renderGdPng($code, $width, $height, $fontPath)
            );
        }

        return 'data:image/svg+xml;base64,' . base64_encode(
            $this->renderSvg($code, $width, $height)
        );
    }

    private function renderGdPng(string $code, int $width, int $height, ?string $fontPath): string
    {
        $canvas = imagecreatetruecolor($width, $height);
        if ($canvas === false) {
            throw new RuntimeException('Failed to initialize GD image canvas.');
        }

        imageantialias($canvas, true);

        // Soft gradient background
        $rStart = random_int(236, 246);
        $gStart = random_int(240, 248);
        $bStart = random_int(245, 255);
        $rEnd = random_int(218, 232);
        $gEnd = random_int(226, 238);
        $bEnd = random_int(236, 248);

        for ($y = 0; $y < $height; $y++) {
            $ratio = $y / max(1, $height - 1);
            $r = (int)($rStart + ($rEnd - $rStart) * $ratio);
            $g = (int)($gStart + ($gEnd - $gStart) * $ratio);
            $b = (int)($bStart + ($bEnd - $bStart) * $ratio);
            $rowColor = imagecolorallocate($canvas, $r, $g, $b);
            imageline($canvas, 0, $y, $width - 1, $y, $rowColor);
        }

        // Subtle background noise dots
        $dotCount = (int)(($width * $height) / 65);
        for ($i = 0; $i < $dotCount; $i++) {
            $dotColor = imagecolorallocatealpha(
                $canvas,
                random_int(100, 170),
                random_int(110, 180),
                random_int(130, 200),
                random_int(40, 85)
            );
            imagefilledellipse(
                $canvas,
                random_int(0, $width - 1),
                random_int(0, $height - 1),
                random_int(1, 3),
                random_int(1, 3),
                $dotColor
            );
        }

        // Faint background interference lines
        for ($i = 0; $i < 4; $i++) {
            $lineColor = imagecolorallocatealpha(
                $canvas,
                random_int(90, 160),
                random_int(100, 170),
                random_int(140, 210),
                random_int(55, 85)
            );
            imageline(
                $canvas,
                random_int(0, (int)($width * 0.3)),
                random_int(0, $height - 1),
                random_int((int)($width * 0.7), $width - 1),
                random_int(0, $height - 1),
                $lineColor
            );
        }

        // High-contrast ink palette for characters
        $palette = [
            [15, 23, 42],    // Slate-900
            [30, 58, 138],   // Blue-900
            [15, 118, 110],  // Teal-700
            [109, 40, 217],  // Violet-700
            [153, 27, 27],   // Red-800
        ];

        $chars = str_split($code);
        $count = count($chars);
        $paddingX = 16;
        $slotWidth = ($width - ($paddingX * 2)) / $count;
        $useTtf = $fontPath !== null && is_file($fontPath) && function_exists('imagettftext');

        foreach ($chars as $idx => $char) {
            [$cr, $cg, $cb] = $palette[random_int(0, count($palette) - 1)];
            $angle = random_int(-22, 22);
            $centerX = (int)($paddingX + ($idx + 0.5) * $slotWidth + random_int(-3, 3));
            $centerY = (int)($height / 2 + random_int(-6, 6));

            if ($useTtf) {
                $fontSize = (int)max(18, min(30, $height * 0.42));
                $ink = imagecolorallocate($canvas, $cr, $cg, $cb);
                $box = imagettfbbox($fontSize, $angle, $fontPath, $char);
                if ($box !== false) {
                    $textW = abs($box[4] - $box[0]);
                    $textH = abs($box[5] - $box[1]);
                    $drawX = (int)($centerX - $textW / 2);
                    $drawY = (int)($centerY + $textH / 2);
                    imagettftext($canvas, $fontSize, $angle, $drawX, $drawY, $ink, $fontPath, $char);
                    continue;
                }
            }

            // Built-in GD glyph scaled & rotated (zero external .ttf dependency)
            $glyph = imagecreatetruecolor(14, 20);
            imagealphablending($glyph, false);
            imagesavealpha($glyph, true);
            $transparent = imagecolorallocatealpha($glyph, 0, 0, 0, 127);
            imagefill($glyph, 0, 0, $transparent);

            $ink = imagecolorallocate($glyph, $cr, $cg, $cb);
            imagestring($glyph, 5, 2, 2, $char, $ink);

            $targetH = (int)max(30, min(48, $height * 0.62));
            $targetW = (int)($targetH * 0.72);
            $scaled = imagescale($glyph, $targetW, $targetH, IMG_BICUBIC);
            imagedestroy($glyph);

            if ($scaled !== false) {
                imagealphablending($scaled, false);
                imagesavealpha($scaled, true);
                $rotBg = imagecolorallocatealpha($scaled, 0, 0, 0, 127);
                $rotated = imagerotate($scaled, (float)$angle, $rotBg);
                imagedestroy($scaled);

                if ($rotated !== false) {
                    imagealphablending($rotated, true);
                    imagesavealpha($rotated, true);
                    $rw = imagesx($rotated);
                    $rh = imagesy($rotated);
                    $destX = (int)($centerX - $rw / 2);
                    $destY = (int)($centerY - $rh / 2);
                    imagecopy($canvas, $rotated, $destX, $destY, 0, 0, $rw, $rh);
                    imagedestroy($rotated);
                }
            }
        }

        // Foreground curved interference arcs
        for ($i = 0; $i < 3; $i++) {
            $arcColor = imagecolorallocatealpha(
                $canvas,
                random_int(60, 130),
                random_int(70, 140),
                random_int(120, 190),
                random_int(45, 75)
            );
            imagearc(
                $canvas,
                random_int((int)($width * 0.2), (int)($width * 0.8)),
                random_int((int)($height * 0.2), (int)($height * 0.8)),
                random_int((int)($width * 0.4), $width),
                random_int((int)($height * 0.5), $height * 2),
                random_int(0, 180),
                random_int(180, 360),
                $arcColor
            );
        }

        // Subtle sinusoidal wave distortion
        $distorted = $this->applyWaveDistortion($canvas, $width, $height);
        imagedestroy($canvas);

        ob_start();
        imagepng($distorted);
        $pngData = (string)ob_get_clean();
        imagedestroy($distorted);

        return $pngData;
    }

    private function applyWaveDistortion(\GdImage $src, int $width, int $height): \GdImage
    {
        $dst = imagecreatetruecolor($width, $height);
        if ($dst === false) {
            throw new RuntimeException('Failed to allocate distorted GD canvas.');
        }

        $bgFallback = imagecolorallocate($dst, 232, 238, 246);
        imagefill($dst, 0, 0, $bgFallback);

        $ampX = random_int(12, 22) / 10.0; // 1.2 - 2.2 px
        $freqX = random_int(14, 24) / 100.0;
        $phaseX = random_int(0, 628) / 100.0;

        $ampY = random_int(10, 18) / 10.0; // 1.0 - 1.8 px
        $freqY = random_int(10, 18) / 100.0;
        $phaseY = random_int(0, 628) / 100.0;

        for ($x = 0; $x < $width; $x++) {
            $offsetY = (int)round(sin($x * $freqY + $phaseY) * $ampY);
            for ($y = 0; $y < $height; $y++) {
                $offsetX = (int)round(sin($y * $freqX + $phaseX) * $ampX);
                $srcX = max(0, min($width - 1, $x + $offsetX));
                $srcY = max(0, min($height - 1, $y + $offsetY));
                $color = imagecolorat($src, $srcX, $srcY);
                imagesetpixel($dst, $x, $y, $color);
            }
        }

        return $dst;
    }

    private function renderSvg(string $code, int $width, int $height): string
    {
        $chars = str_split($code);
        $count = count($chars);
        $paddingX = 18;
        $slotWidth = ($width - ($paddingX * 2)) / $count;

        $palette = ['#0f172a', '#1e3a8a', '#0f766e', '#6d28d9', '#991b1b'];
        $elements = [];

        // Background interference curves
        for ($i = 0; $i < 4; $i++) {
            $x1 = random_int(0, (int)($width * 0.25));
            $y1 = random_int(8, $height - 8);
            $cx = random_int((int)($width * 0.3), (int)($width * 0.7));
            $cy = random_int(4, $height - 4);
            $x2 = random_int((int)($width * 0.75), $width);
            $y2 = random_int(8, $height - 8);
            $elements[] = sprintf(
                '<path d="M%d %d Q%d %d %d %d" fill="none" stroke="#94a3b8" stroke-width="1.3" opacity="0.55"/>',
                $x1,
                $y1,
                $cx,
                $cy,
                $x2,
                $y2
            );
        }

        // Noise dots
        for ($i = 0; $i < 24; $i++) {
            $elements[] = sprintf(
                '<circle cx="%d" cy="%d" r="%d" fill="#64748b" opacity="0.35"/>',
                random_int(4, $width - 4),
                random_int(4, $height - 4),
                random_int(1, 2)
            );
        }

        // Distorted characters
        foreach ($chars as $idx => $char) {
            $x = (int)($paddingX + ($idx + 0.5) * $slotWidth + random_int(-3, 3));
            $y = (int)($height * 0.64 + random_int(-6, 6));
            $angle = random_int(-20, 20);
            $color = $palette[random_int(0, count($palette) - 1)];
            $fontSize = (int)max(22, min(32, $height * 0.45));
            $escaped = htmlspecialchars($char, ENT_QUOTES, 'UTF-8');

            $elements[] = sprintf(
                '<text x="0" y="0" font-family="monospace" font-size="%d" font-weight="700" fill="%s" text-anchor="middle" transform="translate(%d,%d) rotate(%d)">%s</text>',
                $fontSize,
                $color,
                $x,
                $y,
                $angle,
                $escaped
            );
        }

        $body = implode('', $elements);
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{$width}\" height=\"{$height}\" viewBox=\"0 0 {$width} {$height}\">"
            . '<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f1f5f9"/><stop offset="100%" stop-color="#dbeafe"/></linearGradient></defs>'
            . "<rect width=\"{$width}\" height=\"{$height}\" rx=\"6\" fill=\"url(#bg)\"/>"
            . $body
            . '</svg>';
    }
}
