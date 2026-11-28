<?php

declare(strict_types=1);

namespace Aegis\Captcha\Engine;

/**
 * Conservative analysis of client-reported automation hints.
 * All telemetry is untrusted and must never be treated as proof of humanity.
 */
final class EnvironmentDetector
{
    /** @return array{score_penalty: float, flags: list<string>} */
    public static function analyzeEnvironment(array $telemetry): array
    {
        $penalty = 0.0;
        $flags = [];

        // These values are client-controlled. They are risk hints, not attestations.
        if (($telemetry['webdriver'] ?? false) === true) {
            $penalty += 0.22;
            $flags[] = 'WEBDRIVER_SIGNAL';
        }
        if (($telemetry['automationArtifacts'] ?? false) === true || ($telemetry['isAutomated'] ?? false) === true) {
            $penalty += 0.22;
            $flags[] = 'AUTOMATION_ARTIFACT_SIGNAL';
        }

        return ['score_penalty' => min(0.70, $penalty), 'flags' => $flags];
    }

    /**
     * Checks whether a client IP falls inside configured datacenter/hosting CIDRs.
     * Ships empty by default; integrate a maintained ASN/CIDR feed via `datacenter_cidrs`.
     *
     * @param list<string> $cidrs
     */
    public static function isDatacenterIp(string $ip, array $cidrs = []): bool
    {
        return self::ipMatchesList($ip, $cidrs);
    }

    /**
     * Checks if an IP matches any exact IP or IPv4/IPv6 CIDR entry in a list.
     *
     * @param list<string> $entries
     */
    public static function ipMatchesList(string $ip, array $entries): bool
    {
        if ($ip === '' || empty($entries)) {
            return false;
        }

        foreach ($entries as $entry) {
            if (!is_string($entry) || $entry === '') {
                continue;
            }
            if ($entry === $ip || self::ipMatchesCidr($ip, $entry)) {
                return true;
            }
        }

        return false;
    }

    public static function ipMatchesCidr(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return false;
        }
        [$subnet, $bits] = explode('/', $cidr, 2);
        if (!ctype_digit($bits)) {
            return false;
        }
        $ipBin = @inet_pton($ip);
        $subBin = @inet_pton($subnet);
        if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
            return false;
        }

        $maxBits = strlen($ipBin) * 8;
        $prefixLen = (int)$bits;
        if ($prefixLen < 0 || $prefixLen > $maxBits) {
            return false;
        }

        $fullBytes = intdiv($prefixLen, 8);
        $remBits = $prefixLen % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = 0xFF << (8 - $remBits);
            return (ord($ipBin[$fullBytes]) & $mask) === (ord($subBin[$fullBytes]) & $mask);
        }

        return true;
    }
}
