<?php

declare(strict_types=1);

namespace Aegis\Captcha\Crypto;

use RuntimeException;

/**
 * Shared AES-256-GCM token sealing and unsealing utility for challenge engines.
 * Uses HKDF-SHA256 key derivation and versioned associated authenticated data (AAD).
 */
final class SealedToken
{
    private const CIPHER = 'aes-256-gcm';
    private const TAG_LENGTH = 16;
    private const IV_LENGTH = 12;

    /**
     * Encrypts and authenticates an associative payload array into a URL-safe token.
     *
     * @param array<string, mixed> $payload
     */
    public static function seal(array $payload, string $secretKey, string $hkdfInfo, string $aad): string
    {
        $json = json_encode($payload, JSON_THROW_ON_ERROR);
        $iv = random_bytes(self::IV_LENGTH);
        $tag = '';
        $key = hash_hkdf('sha256', $secretKey, 32, $hkdfInfo);

        $ciphertext = openssl_encrypt(
            $json,
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aad,
            self::TAG_LENGTH
        );

        if ($ciphertext === false) {
            throw new RuntimeException('Aegis SealedToken encryption error: ' . openssl_error_string());
        }

        return self::base64UrlEncode($iv . $tag . $ciphertext);
    }

    /**
     * Decrypts, authenticates, and decodes a sealed token. Returns null on any failure.
     *
     * @return array<string, mixed>|null
     */
    public static function unseal(
        string $token,
        string $secretKey,
        string $hkdfInfo,
        string $aad,
        int $maxLength = 2048
    ): ?array {
        if ($token === '' || strlen($token) > $maxLength || !preg_match('/^[A-Za-z0-9_-]+$/', $token)) {
            return null;
        }

        try {
            $raw = self::base64UrlDecode($token);
            if ($raw === false || strlen($raw) < self::IV_LENGTH + self::TAG_LENGTH + 1) {
                return null;
            }

            $iv = substr($raw, 0, self::IV_LENGTH);
            $tag = substr($raw, self::IV_LENGTH, self::TAG_LENGTH);
            $ciphertext = substr($raw, self::IV_LENGTH + self::TAG_LENGTH);

            $key = hash_hkdf('sha256', $secretKey, 32, $hkdfInfo);
            $decrypted = openssl_decrypt(
                $ciphertext,
                self::CIPHER,
                $key,
                OPENSSL_RAW_DATA,
                $iv,
                $tag,
                $aad
            );

            if ($decrypted === false) {
                return null;
            }

            $data = json_decode($decrypted, true, 16, JSON_THROW_ON_ERROR);
            return is_array($data) ? $data : null;
        } catch (\Throwable) {
            return null;
        }
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $data): string|false
    {
        return base64_decode(strtr($data, '-_', '+/') . str_repeat('=', (4 - strlen($data) % 4) % 4), true);
    }
}
