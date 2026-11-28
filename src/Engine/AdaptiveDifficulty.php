<?php

declare(strict_types=1);

namespace Aegis\Captcha\Engine;

use Aegis\Captcha\Security\RateLimiter;

/**
 * Adaptive Difficulty Engine.
 * Dynamically scales Proof-of-Work friction based on client request velocity.
 * Uses durable locked file storage across PHP-FPM workers with an in-memory fallback.
 */
final class AdaptiveDifficulty
{
    private static array $ipRequestCounts = [];

    /**
     * Computes the adaptive challenge difficulty for a given client IP.
     *
     * @param string $clientIp Client IP address
     * @param int $baseDifficulty Base configuration difficulty (1 to 5, default 3)
     * @param int $maxDifficulty Maximum ceiling (default 5)
     */
    public static function calculate(
        string $clientIp,
        int $baseDifficulty = 3,
        int $maxDifficulty = 5,
        ?string $storageDir = null
    ): int {
        $subnet = self::hashIpSubnet($clientIp);
        $now = time();
        $dir = $storageDir ?? self::defaultStorageDir();

        $recentCount = self::recordAndCountDurable($dir, $subnet, $now);
        if ($recentCount === null) {
            $recentCount = self::recordAndCountInMemory($subnet, $now);
        }

        $computedDifficulty = $baseDifficulty;

        if ($recentCount >= 10) {
            $computedDifficulty += 2;
        } elseif ($recentCount >= 4) {
            $computedDifficulty += 1;
        }

        return max(1, min($maxDifficulty, $computedDifficulty));
    }

    private static function recordAndCountDurable(string $dir, string $subnet, int $now): ?int
    {
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return null;
        }

        $file = $dir . DIRECTORY_SEPARATOR . hash('sha256', $subnet) . '.burst';
        $fp = @fopen($file, 'c+');
        if (!$fp) {
            return null;
        }
        if (!flock($fp, LOCK_EX)) {
            fclose($fp);
            return null;
        }

        try {
            rewind($fp);
            $raw = stream_get_contents($fp);
            $timestamps = $raw !== '' ? array_map('intval', explode(',', $raw)) : [];
            $valid = array_filter($timestamps, static fn(int $ts) => $ts > ($now - 60));
            $recentCount = count($valid);
            $valid[] = $now;

            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, implode(',', $valid));
            fflush($fp);
            return $recentCount;
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    private static function recordAndCountInMemory(string $subnet, int $now): int
    {
        if (!isset(self::$ipRequestCounts[$subnet])) {
            self::$ipRequestCounts[$subnet] = [];
        }

        self::$ipRequestCounts[$subnet] = array_filter(
            self::$ipRequestCounts[$subnet],
            static fn(int $ts) => $ts > ($now - 60)
        );

        $recentCount = count(self::$ipRequestCounts[$subnet]);
        self::$ipRequestCounts[$subnet][] = $now;
        return $recentCount;
    }

    private static function defaultStorageDir(): string
    {
        return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aegis_adaptive';
    }

    private static function hashIpSubnet(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $ip);
            return "{$parts[0]}.{$parts[1]}.{$parts[2]}.0";
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $binary = inet_pton($ip);
            if ($binary !== false) {
                return bin2hex(substr($binary, 0, 8));
            }
        }
        return $ip;
    }

    public static function reset(?string $storageDir = null): void
    {
        self::$ipRequestCounts = [];
        $dir = $storageDir ?? self::defaultStorageDir();
        if (is_dir($dir)) {
            foreach (glob($dir . DIRECTORY_SEPARATOR . '*.burst') ?: [] as $file) {
                if (!is_link($file)) {
                    @unlink($file);
                }
            }
        }
    }
}
