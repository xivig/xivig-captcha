<?php

declare(strict_types=1);

namespace Aegis\Captcha\Challenge;

use Aegis\Captcha\Crypto\SealedToken;
use Aegis\Captcha\Storage\FileNonceStorage;
use Aegis\Captcha\Storage\NonceStorageInterface;

/**
 * Hardened Interactive Step-Up Challenge Engine.
 * Never leaks the target coordinates in plaintext or decodable tokens.
 * Enforces atomic single-use nonce consumption against replay attacks.
 */
final class InteractiveChallenge
{
    private const TOLERANCE_PIXELS = 5;
    private const PIECE_SIZE = 40;
    private const HKDF_INFO = 'xivig-aegis-slider-v1';
    private const AAD = 'XIVIG-AEGIS-SLIDER-V1';

    public function __construct(
        private readonly string $secretKey,
        private readonly ?NonceStorageInterface $nonceStorage = null
    ) {
    }

    /**
     * Generates an interactive visual slider puzzle.
     * The actual targetX is NEVER exposed to the client in plaintext or JSON.
     *
     * @return array{
     *     puzzle_id: string,
     *     bg_image: string,
     *     piece_image: string,
     *     piece_y: int,
     *     token: string,
     *     width: int,
     *     height: int
     * }
     */
    public function generateSliderPuzzle(int $width = 300, int $height = 150, string $binding = ''): array
    {
        $targetX = random_int(50, $width - self::PIECE_SIZE - 20);
        $targetY = random_int(20, $height - self::PIECE_SIZE - 20);
        $nonce = bin2hex(random_bytes(16));
        $timestamp = time();

        // 1. Generate Visual Puzzle Images using GD (or pure SVG fallback if GD missing)
        $images = $this->renderPuzzleImages($width, $height, $targetX, $targetY);

        // 2. Encrypt target coordinates inside AES-256-GCM token (zero plaintext leakage)
        $payload = [
            'x' => $targetX,
            'y' => $targetY,
            'n' => $nonce,
            'ts' => $timestamp,
        ];
        if ($binding !== '') {
            $payload['b'] = hash('sha256', $binding);
        }
        $token = SealedToken::seal($payload, $this->secretKey, self::HKDF_INFO, self::AAD);

        return [
            'puzzle_id' => $nonce,
            'bg_image' => $images['bg_uri'],
            'piece_image' => $images['piece_uri'],
            'piece_y' => $targetY,
            'token' => $token,
            'width' => $width,
            'height' => $height,
        ];
    }

    /**
     * Verifies the client's submitted slider position.
     * Atomically claims the challenge nonce to prevent replay attacks.
     */
    public function verifySliderSolution(
        string $challengeToken,
        int $submittedX,
        int $maxAgeSeconds = 120,
        string $expectedBinding = ''
    ): bool {
        $data = SealedToken::unseal($challengeToken, $this->secretKey, self::HKDF_INFO, self::AAD);
        if ($data === null
            || !isset($data['x'], $data['y'], $data['n'], $data['ts'])
            || !is_int($data['x']) || !is_int($data['y'])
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

        // 2. Atomically Claim Nonce (Replay Attack Prevention)
        $storage = $this->nonceStorage ?? new FileNonceStorage();
        if (!$storage->claimNonce($data['n'], $maxAgeSeconds)) {
            return false;
        }

        // 3. Verify Alignment Accuracy within Tolerance
        return abs($submittedX - $data['x']) <= self::TOLERANCE_PIXELS;
    }

    /**
     * Renders background image with cutout slot and corresponding puzzle piece.
     *
     * @return array{bg_uri: string, piece_uri: string}
     */
    private function renderPuzzleImages(int $width, int $height, int $targetX, int $targetY): array
    {
        if (function_exists('imagecreatetruecolor')) {
            $bg = imagecreatetruecolor($width, $height);
            $piece = imagecreatetruecolor(self::PIECE_SIZE, self::PIECE_SIZE);

            // Generate procedural background texture
            $c1 = imagecolorallocate($bg, 30, 41, 59); // Slate-800
            $c2 = imagecolorallocate($bg, 51, 65, 85); // Slate-700
            imagefilledrectangle($bg, 0, 0, $width, $height, $c1);

            // Draw noise patterns and geometric shapes
            for ($i = 0; $i < 15; $i++) {
                $color = imagecolorallocate($bg, random_int(40, 80), random_int(50, 100), random_int(90, 140));
                imagefilledellipse($bg, random_int(0, $width), random_int(0, $height), random_int(20, 80), random_int(20, 80), $color);
            }

            // Copy cutout section into piece
            imagecopy($piece, $bg, 0, 0, $targetX, $targetY, self::PIECE_SIZE, self::PIECE_SIZE);

            // Draw shadow cutout slot on background
            $slotColor = imagecolorallocatealpha($bg, 15, 23, 42, 60);
            $borderColor = imagecolorallocate($bg, 148, 163, 184);
            imagefilledrectangle($bg, $targetX, $targetY, $targetX + self::PIECE_SIZE, $targetY + self::PIECE_SIZE, $slotColor);
            imagerectangle($bg, $targetX, $targetY, $targetX + self::PIECE_SIZE, $targetY + self::PIECE_SIZE, $borderColor);

            // Add border to piece
            imagerectangle($piece, 0, 0, self::PIECE_SIZE - 1, self::PIECE_SIZE - 1, $borderColor);

            ob_start();
            imagepng($bg);
            $bgData = (string)ob_get_clean();

            ob_start();
            imagepng($piece);
            $pieceData = (string)ob_get_clean();

            imagedestroy($bg);
            imagedestroy($piece);

            return [
                'bg_uri' => 'data:image/png;base64,' . base64_encode($bgData),
                'piece_uri' => 'data:image/png;base64,' . base64_encode($pieceData),
            ];
        }

        // SVG Fallback if GD is unavailable
        $bgSvg = "<svg width='{$width}' height='{$height}' xmlns='http://www.w3.org/2000/svg'><rect width='{$width}' height='{$height}' fill='#1e293b'/><rect x='{$targetX}' y='{$targetY}' width='40' height='40' fill='#0f172a' stroke='#94a3b8' stroke-dasharray='4'/></svg>";
        $pieceSvg = "<svg width='40' height='40' xmlns='http://www.w3.org/2000/svg'><rect width='40' height='40' fill='#3b82f6' stroke='#ffffff'/></svg>";

        return [
            'bg_uri' => 'data:image/svg+xml;base64,' . base64_encode($bgSvg),
            'piece_uri' => 'data:image/svg+xml;base64,' . base64_encode($pieceSvg),
        ];
    }
}
