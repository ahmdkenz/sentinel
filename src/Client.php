<?php

namespace Qaify\Sentinel;

use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Qaify\Sentinel\Shield\Shield;
use Qaify\Sentinel\Shield\Store;
use Throwable;

/**
 * Kirim batch ke Qaify: POST {url}/api/sentinel/batch (kontrak contracts/sentinel-batch.schema.json).
 * sensor.shield = versi keputusan Perisai yang sudah dipegang sensor; Qaify mengirim `data.shield` hanya bila berubah.
 */
final class Client
{
    public function send(array $batch): Response
    {
        return Http::withToken((string) config('sentinel.token'))
            ->acceptJson()
            ->timeout((int) config('sentinel.timeout', 5))
            ->withUserAgent('qaify-sentinel/' . Sentinel::VERSION)
            ->post(rtrim((string) config('sentinel.url'), '/') . '/api/sentinel/batch', [
                ...$batch,
                'sensor' => array_filter([
                    'version' => Sentinel::VERSION,
                    'php'     => PHP_VERSION,
                    'laravel' => app()->version(),
                    'mode'    => $this->safe(fn () => app(Shield::class)->mode()),
                    'shield'  => $this->safe(fn () => app(Store::class)->policy()['v']),
                    // TrustProxies salah: semua IP terlihat sebagai IP proxy/CDN, blok per IP tidak berlaku
                    'proxy_ip' => $this->safe(fn () => app(Store::class)->proxySeen()) ?: null,
                ], fn ($v) => $v !== null),
            ]);
    }

    /** Terapkan keputusan Perisai dari balasan Qaify (bila ada). @return bool true bila diperbarui */
    public static function applyShield(Response $response): bool
    {
        try {
            $shield = $response->successful() ? $response->json('data.shield') : null;
            if (! is_array($shield)) {
                return false;
            }
            app(Store::class)->replace($shield);

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    private function safe(callable $fn): mixed
    {
        try {
            return $fn();
        } catch (Throwable) {
            return null;
        }
    }
}
