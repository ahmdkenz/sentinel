<?php

namespace Qaify\Sentinel\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Qaify\Sentinel\AdminTracker;
use Qaify\Sentinel\Buffer;
use Qaify\Sentinel\Classifier;
use Qaify\Sentinel\Detection;
use Qaify\Sentinel\Privacy;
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

        return $this->shield->inspect(
            $request,
            $privacy->hash($request->ip()),
            $isLogin,
            $isLogin && strtoupper($request->getMethod()) === 'POST' ? $this->subject($request, $privacy) : null,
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
        $detection = $method === 'OPTIONS' ? null : $this->classifier->classify(
            $method,
            '/' . ltrim($request->path(), '/'),
            (string) $request->server('QUERY_STRING', ''),
            $status,
            $request->userAgent(),
            $isLogin,
            (bool) config('sentinel.status_events', true),
        );

        // HMAC dengan APP_KEY (stabil walau token sensor dirotasi, tidak pernah keluar dari server aplikasi)
        $privacy = $this->privacy();
        $ip = $request->ip();
        $ipHash = $privacy->hash($ip);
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
