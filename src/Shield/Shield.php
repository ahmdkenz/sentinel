<?php

namespace Qaify\Sentinel\Shield;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Qaify\Sentinel\Classifier;
use Qaify\Sentinel\Detection;
use Qaify\Sentinel\RequestParts;
use Symfony\Component\HttpFoundation\Response;

/**
 * Perisai: menolak request SEBELUM masuk controller. Dipanggil dari Observe::handle(); semua galat = request diteruskan
 * (fail-open), karena perisai yang rusak tidak boleh menjatuhkan aplikasi.
 *
 * Urutan: allowlist → blok IP (Qaify / kotak hukuman lokal, bertingkat) → payload yakin-jahat → probe berkas kritis
 * → user-agent pemindai → throttle login lokal.
 *
 * Blok IP bertingkat: "write" hanya menolak login & method tulis (GET/HEAD/OPTIONS lolos, pengguna asli di IP bersama
 * masih bisa membaca), "full" menolak semuanya. Mode efektif = paling longgar antara .env (QAIFY_SENTINEL_MODE) dan
 * kebijakan Qaify; "observe" = hanya dicatat sebagai flagged.
 */
final class Shield
{
    /**
     * Payload hampir tidak pernah muncul di trafik sah → selalu ditolak. Aturan ini diuji terhadap korpus trafik sah
     * (tests/Accuracy): tidak boleh ada satu pun request sah yang tertolak.
     */
    public const ALWAYS_BLOCK = ['log4shell', 'rce.shell', 'sqli.union', 'sqli.stacked', 'sqli.time', 'lfi.sensitive', 'php.wrapper', 'path.traversal'];

    /** Lebih rawan false positive (konten editor, pencarian bebas) → hanya ditolak bila mode ketat (strict). */
    public const STRICT_ONLY = ['xss.script', 'xss.event', 'xss.js_uri', 'sqli.boolean', 'ssti', 'rce.shell_weak'];

    /** Berkas yang tidak pernah sah diminta lewat aplikasi → 404. */
    public const PROBES = ['path.env', 'path.git', 'path.aws', 'path.secret', 'path.shell', 'path.phpunit'];

    private const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    public function __construct(private readonly Store $store, private readonly Network $network) {}

    /** block | observe | off */
    public function mode(): string
    {
        $env = strtolower((string) config('sentinel.mode', 'block'));
        if ($env === 'off') {
            return 'off';
        }
        $policy = $this->store->policy()['mode'];

        return $env === 'observe' || $policy === 'observe' ? 'observe' : 'block';
    }

    public function strict(): bool
    {
        return $this->store->policy()['strict'] || (bool) config('sentinel.shield.strict', false);
    }

    public function inspect(Request $request, ?string $ipHash, bool $isLogin, ?string $subjectHash, ?RequestParts $parts = null): ?Verdict
    {
        $mode = $this->mode();
        $ip = $request->ip();
        if ($mode === 'off' || $this->network->allowed($ip)) {
            return null;
        }
        $enforce = $mode === 'block';
        $method = strtoupper($request->getMethod());
        $path = '/' . ltrim($request->path(), '/');
        $ref = $ipHash !== null ? substr($ipHash, 0, 12) : null;
        // dikecualikan di Qaify (policy.allow): seperti IP Cloudflare, tidak diblokir per IP; payload jahat tetap ditolak
        $byIp = $ipHash !== null && $this->network->blockable($ip) && ! $this->store->allowed($ipHash);
        $writes = $isLogin || in_array($method, self::WRITE_METHODS, true);

        if ($byIp) {
            $block = $this->store->block($ipHash);
            $penalty = $this->store->penalty($ipHash);
            $hit = match (true) {
                ($block['level'] ?? null) === Store::LEVEL_FULL => ['ip', 'shield.ip'],
                $penalty === Store::LEVEL_FULL                   => ['penalty', 'shield.penalty'],
                $writes && $block !== null                      => ['ip', 'shield.ip'],
                $writes && $penalty !== null                    => ['penalty', 'shield.penalty'],
                default                                          => null,
            };
            if ($hit !== null) {
                return new Verdict($hit[0], $hit[1], 403, $enforce, $ref);
            }
        }

        if ($method !== 'OPTIONS') {
            $payload = ($parts ?? RequestParts::fromRequest($request))->payloadRule();
            if ($payload !== null && (in_array($payload, self::ALWAYS_BLOCK, true) || ($this->strict() && in_array($payload, self::STRICT_ONLY, true)))) {
                return new Verdict('payload', $payload, 403, $enforce, $ref);
            }
        }

        $probe = Classifier::probeRule($path);
        if ($probe !== null && in_array($probe, self::PROBES, true)) {
            return new Verdict('probe', $probe, 404, $enforce);
        }

        // UA qaify (scan Qaify sendiri) tidak diblokir karena UA-nya; pemalsu tetap kena aturan payload di atas
        $agent = Classifier::agent($request->userAgent());
        if ($agent !== null && $agent !== 'qaify') {
            return new Verdict('scanner', "ua.{$agent}", 403, $enforce, $ref);
        }

        if ($isLogin && $method === 'POST') {
            $window = $this->loginWindow();
            if ($byIp && $this->count('login:ip:' . $ipHash) >= (int) config('sentinel.shield.login_max_per_ip', 20)) {
                return new Verdict('throttle', 'login.throttle_ip', 429, $enforce, $ref, $window);
            }
            if ($subjectHash !== null && $this->count('login:sub:' . $subjectHash) >= (int) config('sentinel.shield.login_max_per_subject', 10)) {
                return new Verdict('throttle', 'login.throttle_account', 429, $enforce, $ref, $window);
            }
        }

        return null;
    }

    /**
     * Setelah respons (Observe::terminate): penghitung throttle login & kotak hukuman lokal.
     * Request yang ditolak perisai tidak dihitung sebagai "login gagal" (bukan aplikasi yang menolak).
     */
    public function after(Request $request, Response $response, ?Verdict $verdict, ?Detection $detection, ?string $ipHash, ?string $subjectHash, bool $isLogin): void
    {
        $ip = $request->ip();
        $blockable = $ipHash !== null && $this->network->blockable($ip);
        // IP yang dikecualikan di Qaify: tanpa kotak hukuman lokal & penghitung login per IP
        $byIp = $blockable && ! $this->store->allowed($ipHash);
        // TrustProxies belum benar: IP CDN, atau IP privat padahal request membawa X-Forwarded-For (di belakang reverse
        // proxy). Semua pengguna lalu berbagi satu IP: blok per IP tidak berlaku dan login gagal mereka tertumpuk.
        if ($this->network->isProxy($ip) || ($ip !== null && ! $blockable && $request->headers->has('X-Forwarded-For')
            && ! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE))) {
            $this->store->markProxySeen();
        }

        if ($verdict !== null) {
            if ($verdict->enforced && $byIp && in_array($verdict->source, ['payload', 'probe', 'scanner'], true)
                && Classifier::agent($request->userAgent()) !== 'qaify') {
                $this->strike($ipHash);
            }

            return;
        }

        if ($detection?->kind === 'auth_failed') {
            if ($byIp) {
                $this->hit('login:ip:' . $ipHash, $this->loginWindow());
            }
            if ($subjectHash !== null) {
                $this->hit('login:sub:' . $subjectHash, $this->loginWindow());
            }
        } elseif ($isLogin && $subjectHash !== null && $response->isSuccessful()) {
            Cache::forget('qaify-shield:login:sub:' . $subjectHash);
        }
    }

    /** Pelanggaran berulang dari satu IP → kotak hukuman lokal tanpa menunggu Qaify (write, lalu full). */
    private function strike(string $ipHash): void
    {
        $window = 60 * (int) config('sentinel.shield.penalty_window_minutes', 10);
        $n = $this->hit('strikes:' . $ipHash, $window);
        $seconds = 60 * (int) config('sentinel.shield.penalty_minutes', 30);

        if ($n === (int) config('sentinel.shield.penalty_full_after', 20)) {
            $this->store->setPenalty($ipHash, Store::LEVEL_FULL, $seconds);
        } elseif ($n === (int) config('sentinel.shield.penalty_write_after', 5)) {
            $this->store->setPenalty($ipHash, Store::LEVEL_WRITE, $seconds);
        }
    }

    private function loginWindow(): int
    {
        return 60 * max(1, (int) config('sentinel.shield.login_window_minutes', 10));
    }

    private function count(string $key): int
    {
        return (int) Cache::get('qaify-shield:' . $key, 0);
    }

    /** Penghitung berjendela tetap (dimulai pada hit pertama). */
    private function hit(string $key, int $seconds): int
    {
        $key = 'qaify-shield:' . $key;
        Cache::add($key, 0, $seconds);

        return (int) Cache::increment($key);
    }
}
