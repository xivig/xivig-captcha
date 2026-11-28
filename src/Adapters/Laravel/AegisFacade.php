<?php

declare(strict_types=1);

namespace Aegis\Captcha\Adapters\Laravel;

use Illuminate\Support\Facades\Facade;

/** @method static array createChallenge(string $clientIp, string $userAgent, ?int $difficulty = null)
 *  @method static \Aegis\Captcha\Http\AegisResponse verify(string $base64Payload, string $clientIp, string $userAgent)
 *  @method static array createImageChallenge(int $length = 5, int $width = 220, int $height = 70)
 *  @method static bool verifyImageChallenge(string $token, string $code)
 *  @method static array createAudioChallenge()
 *  @method static bool verifyAudioChallenge(string $token, string $digits)
 *  @method static string renderWidget(string $containerId = 'aegis-container', string $workerUrl = '/vendor/aegis/js/aegis-worker.js')
 *  @method static string renderScript(string $assetUrl = '/vendor/aegis/js/aegis.js')
 *  @method static string renderStyle(string $assetUrl = '/vendor/aegis/css/aegis.css')
 */
final class AegisFacade extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'aegis.captcha';
    }
}
