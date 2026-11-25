<?php

namespace Qaify\Sentinel\Shield;

/**
 * Siapa yang boleh diblokir per-IP.
 * - allowlist (QAIFY_SENTINEL_ALLOW): tidak pernah diblokir sama sekali (kantor, VPN admin, monitor sendiri);
 * - IP privat/loopback dan rentang proxy/CDN: tidak pernah diblokir PER-IP. Bila TrustProxies keliru, semua request
 *   terlihat datang dari IP proxy/CDN; memblokir IP itu = memblokir semua pengguna. Payload jahat tetap ditolak per request.
 */
final class Network
{
    /**
     * Rentang Cloudflare (https://www.cloudflare.com/ips/). Proxy lain (Fastly, CloudFront, load balancer sendiri)
     * ditambahkan lewat config sentinel.shield.proxy_ranges.
     */
    public const CDN_RANGES = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
        '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    /** @param list<string> $allow @param list<string> $proxies */
    public function __construct(private readonly array $allow = [], private readonly array $proxies = []) {}

    public static function fromConfig(): self
    {
        return new self(
            self::list(config('sentinel.allow', [])),
            [...self::CDN_RANGES, ...self::list(config('sentinel.shield.proxy_ranges', []))],
        );
    }

    public function allowed(?string $ip): bool
    {
        return $ip !== null && self::inAny($ip, $this->allow);
    }

    /** IP boleh diblokir per-IP (blocklist Qaify, kotak hukuman, throttle login per IP)? */
    public function blockable(?string $ip): bool
    {
        if ($ip === null || ! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }

        return ! self::inAny($ip, $this->allow) && ! $this->isProxy($ip);
    }

    public function isProxy(?string $ip): bool
    {
        return $ip !== null && self::inAny($ip, $this->proxies);
    }

    /** @param list<string> $ranges CIDR atau IP tunggal */
    public static function inAny(string $ip, array $ranges): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }
        foreach ($ranges as $range) {
            if (self::contains($packed, $range)) {
                return true;
            }
        }

        return false;
    }

    private static function contains(string $packed, string $range): bool
    {
        [$net, $bits] = str_contains($range, '/') ? explode('/', $range, 2) : [$range, null];
        $netPacked = @inet_pton(trim($net));
        if ($netPacked === false || strlen($netPacked) !== strlen($packed)) {
            return false;
        }
        $bits = $bits === null ? strlen($packed) * 8 : max(0, min(strlen($packed) * 8, (int) $bits));
        $bytes = intdiv($bits, 8);
        if (substr($packed, 0, $bytes) !== substr($netPacked, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rest)) & 0xFF;

        return (ord($packed[$bytes]) & $mask) === (ord($netPacked[$bytes]) & $mask);
    }

    /** "a, b" | ["a","b"] → ["a","b"] */
    private static function list(mixed $value): array
    {
        $items = is_string($value) ? explode(',', $value) : (array) $value;

        return array_values(array_filter(array_map(fn ($v) => trim((string) $v), $items), fn ($v) => $v !== ''));
    }
}
