<?php

namespace Qaify\Sentinel;

use Illuminate\Http\Request;
use Illuminate\Support\Str;

/**
 * Bagian request yang diperiksa aturan payload. Isinya tidak pernah dikirim ke Qaify; yang keluar hanya id aturan.
 * - path (mentah, di-decode Classifier);
 * - query dipecah per parameter: kunci & nilai diperiksa terpisah, jadi `?a=1&&id=2` tidak terbaca sebagai `&&id`
 *   dan anchor akhir-nilai ($) bekerja;
 * - body (POST/PUT/PATCH/DELETE): nilai & kunci JSON / form / field teks multipart, sampai body_max_bytes, kedalaman 8,
 *   tanpa field rahasia (body_skip_fields) dan berkas unggahan;
 * - header: hanya untuk aturan Log4Shell (vektor utamanya UA / X-Api-Version / Referer).
 * Nilai panjang dipotong menjadi kepala + ekor supaya padding tidak bisa mendorong payload keluar jendela.
 * Hasil aturan di-memo: dihitung sekali di Observe::handle(), dipakai lagi oleh Shield & pencatatan.
 */
final class RequestParts
{
    private const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
    private const MAX_DEPTH = 8;
    private const MAX_LEAVES = 500;

    /** Jendela per nilai query / path. */
    private const VALUE_HEAD = 8192;
    private const VALUE_TAIL = 2048;

    /** Jendela per nilai body (anggaran total = body_max_bytes). */
    private const BODY_HEAD = 4096;
    private const BODY_TAIL = 1024;

    private string|false|null $rule = null;

    /**
     * @param list<string> $values path + kunci/nilai query
     * @param list<string> $body kunci/nilai body
     * @param list<string> $headers nilai header (hanya Log4Shell)
     */
    public function __construct(
        public readonly array $values,
        public readonly array $body = [],
        public readonly array $headers = [],
    ) {}

    public static function fromRequest(Request $request): self
    {
        $method = strtoupper($request->getMethod());
        $body = [];
        if (in_array($method, self::WRITE_METHODS, true) && config('sentinel.inspect_body', true)) {
            $budget = max(0, (int) config('sentinel.body_max_bytes', 32768));
            $skip = array_map('strtolower', (array) config('sentinel.body_skip_fields', []));
            // Illuminate\Http\Request::$request = sumber input (JSON yang sudah di-decode, atau form); berkas tidak ikut
            self::leaves($request->request->all(), $body, $budget, 0, $skip);
        }

        $headers = [];
        foreach ($request->headers->all() as $name => $values) {
            if ($name === 'cookie' || $name === 'authorization') {
                continue;
            }
            foreach ((array) $values as $value) {
                if (is_string($value) && str_contains($value, '${')) {
                    $headers[] = self::window($value, self::VALUE_HEAD, self::VALUE_TAIL);
                }
            }
        }

        return new self(
            self::split('/' . ltrim($request->path(), '/'), (string) $request->server('QUERY_STRING', '')),
            $body,
            $headers,
        );
    }

    /** Untuk uji & pemanggil lama (Classifier::payloadRule(path, query)). */
    public static function fromStrings(string $path, string $query = '', array $body = [], array $headers = []): self
    {
        $leaves = [];
        $budget = PHP_INT_MAX;
        self::leaves($body, $leaves, $budget, 0, []);

        return new self(self::split($path, $query), $leaves, array_values(array_filter($headers, 'is_string')));
    }

    /** Aturan payload pertama yang cocok (di-memo). */
    public function payloadRule(): ?string
    {
        if ($this->rule === null) {
            $this->rule = Classifier::matchParts($this) ?? false;
        }

        return $this->rule === false ? null : $this->rule;
    }

    /** @return list<string> path + tiap kunci & nilai query */
    private static function split(string $path, string $query): array
    {
        $values = [self::window(ltrim($path, '/'), self::VALUE_HEAD, self::VALUE_TAIL)];
        if ($query === '') {
            return $values;
        }
        foreach (explode('&', $query) as $piece) {
            if ($piece === '') {
                continue;
            }
            [$key, $value] = array_pad(explode('=', $piece, 2), 2, null);
            if ($key !== '') {
                $values[] = self::window($key, self::VALUE_HEAD, self::VALUE_TAIL);
            }
            if ($value !== null && $value !== '') {
                $values[] = self::window($value, self::VALUE_HEAD, self::VALUE_TAIL);
            }
        }

        return $values;
    }

    /** @param list<string> $out @param list<string> $skip pola Str::is (huruf kecil) */
    private static function leaves(mixed $data, array &$out, int &$budget, int $depth, array $skip): void
    {
        if ($budget <= 0 || $depth > self::MAX_DEPTH || count($out) >= self::MAX_LEAVES) {
            return;
        }
        if (is_array($data)) {
            foreach ($data as $key => $value) {
                if (is_string($key)) {
                    if ($skip !== [] && Str::is($skip, strtolower($key))) {
                        continue;
                    }
                    self::leaves($key, $out, $budget, $depth + 1, $skip);
                }
                self::leaves($value, $out, $budget, $depth + 1, $skip);
                if ($budget <= 0) {
                    return;
                }
            }

            return;
        }
        if (is_string($data) && $data !== '' && ! is_numeric($data)) {
            $piece = self::window($data, self::BODY_HEAD, self::BODY_TAIL);
            $out[] = $piece;
            $budget -= strlen($piece);
        }
    }

    private static function window(string $value, int $head, int $tail): string
    {
        return strlen($value) <= $head + $tail ? $value : substr($value, 0, $head) . "\n" . substr($value, -$tail);
    }
}
