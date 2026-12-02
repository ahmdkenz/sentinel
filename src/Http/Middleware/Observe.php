<?php

namespace Qaify\Sentinel\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Support\Facades\Cache;
use Qaify\Sentinel\AdminTracker;
use Qaify\Sentinel\Buffer;
use Qaify\Sentinel\Classifier;
use Qaify\Sentinel\Detection;
use Qaify\Sentinel\Privacy;
use Qaify\Sentinel\RequestParts;
use Qaify\Sentinel\Sentinel;
use Qaify\Sentinel\Shield\Shield;
use Qaify\Sentinel\Shield\Verdict;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Middleware global.
 * - handle(): Perisai menilai request SEBELUM controller; ditolak = respons 403/404/429 langsung (mode block),
 *   atau hanya ditandai (mode observe). Galat apa pun di perisai = request diteruskan (fail-open).
 * - terminate(): pencatatan setelah respons terkirim, jadi pengguna tidak menunggu sensor.
 * Seluruhnya dibungkus try/catch: sensor tidak pernah menggagalkan request.
 */
final class Observe
{
    public const VERDICT = 'qaify_shield_verdict';
    public const PARTS = 'qaify_sentinel_parts';

    public function __construct(
        private readonly Classifier $classifier,
        private readonly Buffer $buffer,
        private readonly AdminTracker $admins,
        private readonly Shield $shield,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $verdict = null;
        try {
            $verdict = $this->inspect($request);
        } catch (Throwable) {
            // fail-open: perisai rusak bukan alasan aplikasi berhenti melayani
        }
        if ($verdict !== null) {
            $request->attributes->set(self::VERDICT, $verdict);
            if ($verdict->enforced) {
                return $verdict->response();
            }
        }

        return $next($request);
    }

    public function terminate(Request $request, Response $response): void
    {
        try {
            $this->record($request, $response);
        } catch (Throwable) {
            // diam: sensor keamanan bukan alasan aplikasi error
        }
    }

    private function inspect(Request $request): ?Verdict
    {
        if (! $this->active($request)) {
            return null;
        }
        $privacy = $this->privacy();
        $isLogin = $this->isLogin($request);
        // body dibaca sebelum controller (controller bisa mengubah input); aturan dihitung sekali untuk perisai & catatan
        $parts = RequestParts::fromRequest($request);
        $request->attributes->set(self::PARTS, $parts);

        return $this->shield->inspect(
            $request,
            $privacy->hash(Privacy::ipKey($request->ip())),
            $isLogin,
            $isLogin && strtoupper($request->getMethod()) === 'POST' ? $this->subject($request, $privacy) : null,
            $parts,
        );
    }

    private function record(Request $request, Response $response): void
    {
        if (! $this->active($request)) {
            return;
        }

        $status = $response->getStatusCode();
        $method = strtoupper($request->getMethod());
        $isLogin = $this->isLogin($request);
        $verdict = $request->attributes->get(self::VERDICT);
        $verdict = $verdict instanceof Verdict ? $verdict : null;
        $parts = $request->attributes->get(self::PARTS);
        $detection = $method === 'OPTIONS' ? null : $this->classifier->classify(
            $method,
            '/' . ltrim($request->path(), '/'),
            (string) $request->server('QUERY_STRING', ''),
            $status,
            $request->userAgent(),
            $isLogin,
            (bool) config('sentinel.status_events', true),
            $parts instanceof RequestParts ? $parts : RequestParts::fromRequest($request),
            $isLogin && $method === 'POST' ? self::loginFailed($request, $response, $status) : false,
        );
        if ($detection?->kind === 'probe_path') {
            $detection = self::refineProbe($request, $response, $detection);
        }

        // HMAC dengan APP_KEY (stabil walau token sensor dirotasi, tidak pernah keluar dari server aplikasi);
        // IPv6 per /64: satu pelanggan = satu /64, berganti alamat di dalamnya tidak lolos dari aturan per IP
        $privacy = $this->privacy();
        $ip = $request->ip();
        $ipHash = $privacy->hash(Privacy::ipKey($ip));
        if ($detection === null && $status === 404 && $ipHash !== null) {
            $detection = $this->notFoundBurst($ipHash, $request->userAgent());
        }
        $loginSubject = $isLogin && $method === 'POST' ? $this->subject($request, $privacy) : null;
        $subject = null;

        // ditolak / ditandai perisai tanpa deteksi yang lebih berarti (mis. blok IP pada GET biasa, atau mode observe
        // yang meloloskan request): kejadian "blocked" dengan aturan perisai
        if ($verdict !== null && ! in_array($detection?->kind, ['payload', 'probe_path', 'scanner', 'auth_failed'], true)) {
            $detection = new Detection('blocked', $verdict->rule, 'low', Classifier::agent($request->userAgent()));
        }

        if ($detection === null && in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true) && $status < 400) {
            $detection = $this->adminAction($request, $ipHash, $privacy, $subject);
        } elseif ($detection?->kind === 'auth_failed') {
            $subject = $loginSubject;
        }

        $this->shield->after($request, $response, $verdict, $detection, $ipHash, $loginSubject, $isLogin);

        $this->buffer->append($status, $detection ? array_filter([
            'kind'         => $detection->kind,
            'rule'         => $detection->rule,
            'severity'     => $detection->severity,
            'method'       => $method,
            'path'         => mb_substr('/' . ltrim($request->path(), '/'), 0, 255),
            'status'       => $status,
            'ip_hash'      => $ipHash,
            'ip_prefix'    => Privacy::prefix($ip),
            'subject_hash' => $subject,
            'agent'        => $detection->agent,
            'action'       => $verdict === null ? null : ($verdict->enforced ? 'blocked' : 'flagged'),
            'scan_tag'     => self::scanTag($request),
        ], fn ($v) => $v !== null) : null);
    }

    /**
     * Login ditolak aplikasi? 401/403/429 (API biasa), 422 dengan error pada field login (Laravel Fortify / Breeze
     * versi JSON), atau redirect dengan error sesi pada field login (form web). 422 karena field kosong pada field
     * lain (mis. password wajib diisi saja) tidak dihitung.
     */
    private static function loginFailed(Request $request, Response $response, int $status): bool
    {
        if (in_array($status, [401, 403, 429], true)) {
            return true;
        }
        $fields = (array) config('sentinel.login_fields', ['username', 'email']);
        if ($status === 422) {
            $errors = json_decode((string) $response->getContent(), true)['errors'] ?? null;

            return is_array($errors) && array_intersect($fields, array_keys($errors)) !== [];
        }
        if ($response->isRedirection() && $request->hasSession()) {
            $errors = $request->session()->get('errors');
            if (is_object($errors) && method_exists($errors, 'getBag')) {
                foreach ($fields as $field) {
                    if ($errors->getBag('default')->has($field)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Probe yang ternyata rute sah aplikasi (Telescope, "pma/izin", unduhan laporan .zip) bukan serangan; berkas
     * rahasia (.env, .git, kredensial) tetap probe. Dijawab 2xx berupa halaman HTML (SPA catch-all / halaman umum)
     * = berkasnya tidak tersaji → severity low, bukan "TERSAJI".
     */
    private static function refineProbe(Request $request, Response $response, Detection $detection): ?Detection
    {
        $route = $request->route();
        if ($route instanceof Route && ! $route->isFallback && ! in_array($detection->rule, Classifier::ALWAYS_PROBE, true)
            && Classifier::probeRule($route->uri()) !== null) {
            return null;
        }
        $type = strtolower((string) $response->headers->get('Content-Type', ''));
        if ($detection->severity === 'high' && str_contains($type, 'text/html')) {
            return new Detection($detection->kind, $detection->rule, 'low', $detection->agent);
        }

        return $detection;
    }

    /**
     * Pemindai yang menyamarkan user-agent tetap meninggalkan jejak: banyak 404 dari satu IP dalam waktu singkat.
     * Sekali per menit per IP setelah ambang tercapai → kejadian scanner "behavior.404_burst".
     */
    private function notFoundBurst(string $ipHash, ?string $userAgent): ?Detection
    {
        $limit = (int) config('sentinel.scanner_404_per_minute', 30);
        if ($limit <= 0) {
            return null;
        }
        $key = 'qaify-sentinel:404:' . $ipHash;
        Cache::add($key, 0, 60);
        $n = (int) Cache::increment($key);
        if ($n < $limit || ! Cache::add($key . ':sent', 1, 60)) {
            return null;
        }

        return new Detection('scanner', 'behavior.404_burst', 'medium', Classifier::agent($userAgent));
    }

    /**
     * Header X-Qaify-Scan (token per scan dari Qaify) → sha256-nya. Token mentah tidak pernah dikirim; Qaify
     * mencocokkan hash ini dengan scan yang sedang berjalan, jadi scan Qaify tetap dikenali di belakang proxy/CDN.
     * User-agent saja bisa ditiru siapa pun. Nilai yang bentuknya bukan token diabaikan.
     */
    private static function scanTag(Request $request): ?string
    {
        $token = $request->headers->get('X-Qaify-Scan');

        return is_string($token) && preg_match('/^[a-f0-9]{64}$/', $token) === 1 ? hash('sha256', $token) : null;
    }

    private function active(Request $request): bool
    {
        return Sentinel::configured() && ! $request->is(...(array) config('sentinel.ignore_paths', []));
    }

    private function isLogin(Request $request): bool
    {
        return $request->is(...(array) config('sentinel.login_paths', []));
    }

    private function privacy(): Privacy
    {
        return new Privacy('qaify-sentinel:' . (string) config('app.key'));
    }

    /** HMAC username login (field pertama yang terisi); nilainya tidak pernah dikirim. */
    private function subject(Request $request, Privacy $privacy): ?string
    {
        foreach ((array) config('sentinel.login_fields', ['username', 'email']) as $field) {
            $value = $request->input($field);
            if (is_string($value) && $value !== '') {
                return $privacy->hash($value);
            }
        }

        return null;
    }

    private function adminAction(Request $request, ?string $ipHash, Privacy $privacy, ?string &$subject): ?Detection
    {
        $user = $request->user();
        if (! $user || ! $ipHash || ! $this->admins->isAdmin($user)) {
            return null;
        }
        $key = (string) $user->getAuthIdentifier();
        if (! $this->admins->seen($key, $ipHash)) {
            return null;
        }
        $subject = $privacy->hash('user:' . $key);

        return new Detection('admin_new_ip', 'admin.new_ip', 'medium', null);
    }
}
