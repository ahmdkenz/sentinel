<?php

namespace Qaify\Sentinel\Shield;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Response as HttpResponse;
use Symfony\Component\HttpFoundation\Response;

/**
 * Keputusan Perisai untuk satu request. enforced=false (mode observe) = hanya dicatat "akan diblokir" (flagged).
 * source: payload | probe | scanner | ip (blok dari Qaify) | penalty (kotak hukuman lokal) | throttle (login).
 */
final class Verdict
{
    public function __construct(
        public readonly string $source,
        public readonly string $rule,
        public readonly int $status,
        public readonly bool $enforced,
        public readonly ?string $ref = null,
        public readonly ?int $retryAfter = null,
    ) {}

    /** Blok berbasis IP: bila tidak ada deteksi lain, dicatat sebagai kejadian kind "blocked". */
    public function byIp(): bool
    {
        return in_array($this->source, ['ip', 'penalty'], true);
    }

    public function response(): Response
    {
        // probe berkas sensitif: jawab seperti berkas tidak ada (tanpa memberi tahu bahwa ada perisai)
        if ($this->status === 404) {
            return new HttpResponse('Not Found', 404, ['Content-Type' => 'text/plain; charset=UTF-8']);
        }

        $body = ['message' => $this->status === 429 ? 'Too many attempts. Please try again later.' : 'Request blocked.'];
        if ($this->ref !== null) {
            // kode referensi untuk pengguna asli yang ikut terblokir (IP bersama): admin mencarinya di SOC → Perisai
            $body['ref'] = $this->ref;
        }
        $headers = ['X-Qaify-Shield' => $this->rule, 'Cache-Control' => 'no-store'];
        if ($this->retryAfter !== null) {
            $headers['Retry-After'] = (string) $this->retryAfter;
        }

        return new JsonResponse($body, $this->status, $headers);
    }
}
