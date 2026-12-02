<?php

namespace Qaify\Sentinel\Tests\Accuracy;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Qaify\Sentinel\Tests\TestCase;

/**
 * Alat ukur akurasi sensor: korpus serangan (fixtures/attacks.php) dan trafik sah (fixtures/benign.php) dijalankan
 * lewat aplikasi uji sungguhan (middleware, Perisai, rute), lalu dihitung:
 * - recall: serangan yang tercatat dengan kind yang benar (plus aturan tepat & severity yang diharapkan);
 * - false positive: request sah yang ditandai sebagai serangan, dan yang DIBLOKIR perisai.
 * Tabel dicetak ke STDERR (`composer accuracy`). Tiap kasus memakai IP sendiri & cache bersih supaya kotak hukuman
 * dan throttle dari kasus lain tidak ikut memengaruhi.
 */
final class AccuracyTest extends TestCase
{
    private const ATTACK_KINDS = ['payload', 'probe_path', 'scanner', 'auth_failed'];

    /** Ambang lulus. */
    private const MIN_RECALL = 0.95;
    private const MAX_BENIGN_FLAGGED = 0.03;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('session.driver', 'array');
    }

    protected function defineRoutes($router): void
    {
        $login = fn (Request $r) => $r->input('password') === 'benar'
            ? response()->json(['token' => 'x'])
            : response()->json(['message' => 'Username atau password salah'], 401);
        Route::post('/api/v1/auth/login', $login);
        Route::post('/api/login', $login);

        // gaya Laravel Fortify / Breeze: 422 untuk JSON, redirect + error sesi untuk form web
        Route::middleware('web')->post('/login', function (Request $r) {
            if ($r->input('password') === 'benar') {
                return $r->expectsJson() ? response()->json(['two_factor' => false]) : redirect('/home');
            }
            $message = 'Kredensial tidak cocok dengan data kami.';

            return $r->expectsJson()
                ? response()->json(['message' => $message, 'errors' => ['email' => [$message]]], 422)
                : back()->withErrors(['email' => $message]);
        });

        // rute sah yang namanya mirip probe
        Route::get('/telescope/requests', fn () => response()->json(['entries' => []]));
        Route::get('/pma/izin', fn () => response()->json(['izin' => []]));
        Route::get('/laporan/export.zip', fn () => response('PK', 200, ['Content-Type' => 'application/zip']));
        Route::get('/docs/{page}', fn () => response('<h1>Docs</h1>', 200, ['Content-Type' => 'text/html']));
        Route::get('/blog/{slug}', fn () => response('<h1>Blog</h1>', 200, ['Content-Type' => 'text/html']));

        // SPA catch-all: semua path di bawah /app dijawab index.html
        Route::get('/app/{any}', fn () => response('<!doctype html><div id="app"></div>', 200, ['Content-Type' => 'text/html; charset=UTF-8']))
            ->where('any', '.*');
        Route::any('/files/{any}', fn () => response()->json(['ok' => true]))->where('any', '.*');
        Route::any('/api/{rest?}', fn () => response()->json(['ok' => true]))->where('rest', '.*');
        Route::fallback(fn () => response('Not Found', 404));
    }

    public function test_akurasi_korpus(): void
    {
        $attacks = require __DIR__ . '/fixtures/attacks.php';
        $benign = require __DIR__ . '/fixtures/benign.php';
        $n = 0;

        $missed = $wrongRule = $wrongSeverity = [];
        $detected = $exactRule = $blockedAttacks = 0;
        $byCategory = [];
        foreach ($attacks as $row) {
            [$kind, $rule, $method, $uri, $opts] = $row + [4 => []];
            [$response, $events] = $this->send($method, $uri, $opts, ++$n);
            $hit = collect($events)->first(fn ($e) => $e['kind'] === $kind);
            $category = $kind === 'payload' ? (isset($opts['json']) || isset($opts['form']) ? 'payload (body)' : (isset($opts['headers']) ? 'payload (header)' : 'payload (path/query)')) : $kind;
            $byCategory[$category] ??= [0, 0];
            $byCategory[$category][1]++;
            if ($hit === null) {
                $missed[] = "{$rule}  {$method} " . self::short($uri, $opts) . '  → ' . (collect($events)->pluck('rule')->implode(',') ?: 'tidak ada');

                continue;
            }
            $detected++;
            $byCategory[$category][0]++;
            if ($hit['rule'] === $rule) {
                $exactRule++;
            } else {
                $wrongRule[] = "{$rule} ≠ {$hit['rule']}  " . self::short($uri, $opts);
            }
            if (isset($opts['severity']) && $hit['severity'] !== $opts['severity']) {
                $wrongSeverity[] = "{$rule} severity {$hit['severity']} (harusnya {$opts['severity']})  " . self::short($uri, $opts);
            }
            if (($hit['action'] ?? null) === 'blocked') {
                $blockedAttacks++;
            }
        }

        $flagged = $blocked = [];
        foreach ($benign as $row) {
            [$method, $uri, $opts] = $row + [2 => []];
            [$response, $events] = $this->send($method, $uri, $opts, ++$n);
            $bad = collect($events)->filter(fn ($e) => in_array($e['kind'], self::ATTACK_KINDS, true));
            $label = "{$method} " . self::short($uri, $opts);
            if ($bad->contains(fn ($e) => ($e['action'] ?? null) === 'blocked') || $response->headers->has('X-Qaify-Shield')) {
                $blocked[] = $label . '  → ' . $bad->pluck('rule')->implode(',');
            } elseif ($bad->isNotEmpty()) {
                $flagged[] = $label . '  → ' . $bad->pluck('rule')->implode(',');
            }
        }

        $total = count($attacks);
        $recall = $detected / max(1, $total);
        $benignFlagged = (count($flagged) + count($blocked)) / max(1, count($benign));

        $lines = [
            '',
            '══ Akurasi Sentinel ' . str_repeat('═', 50),
            sprintf('Korpus: %d serangan, %d request sah', $total, count($benign)),
            sprintf('Recall (terdeteksi)      : %d/%d  %.1f%%', $detected, $total, 100 * $recall),
            sprintf('  aturan tepat           : %d/%d', $exactRule, $total),
            sprintf('  ditolak di sensor      : %d/%d', $blockedAttacks, $total),
        ];
        foreach ($byCategory as $category => [$ok, $all]) {
            $lines[] = sprintf('  %-22s : %d/%d', $category, $ok, $all);
        }
        $lines[] = sprintf('Sah ditandai serangan    : %d/%d  %.1f%%', count($flagged) + count($blocked), count($benign), 100 * $benignFlagged);
        $lines[] = sprintf('Sah DIBLOKIR             : %d', count($blocked));
        foreach (['Lolos' => $missed, 'Aturan beda' => $wrongRule, 'Severity salah' => $wrongSeverity, 'Sah DIBLOKIR' => $blocked, 'Sah ditandai' => $flagged] as $title => $rows) {
            if ($rows !== []) {
                $lines[] = "── {$title}:";
                foreach ($rows as $row) {
                    $lines[] = '   ' . $row;
                }
            }
        }
        fwrite(STDERR, implode(PHP_EOL, $lines) . PHP_EOL);

        $this->assertSame([], $blocked, 'Request sah tidak boleh diblokir');
        $this->assertSame([], $wrongSeverity, 'Severity probe tersaji harus tepat');
        $this->assertGreaterThanOrEqual(self::MIN_RECALL, $recall, 'Recall korpus serangan');
        $this->assertLessThanOrEqual(self::MAX_BENIGN_FLAGGED, $benignFlagged, 'Request sah yang ditandai serangan');
    }

    /** @return array{0: TestResponse, 1: list<array>} respons + kejadian yang tercatat untuk satu request */
    private function send(string $method, string $uri, array $opts, int $n): array
    {
        $this->resetSensor();
        $headers = $opts['headers'] ?? [];
        $this->flushHeaders();
        $this->withServerVariables(['REMOTE_ADDR' => sprintf('45.%d.%d.7', intdiv($n, 250) + 1, $n % 250)]);

        $method = strtoupper($method);
        $response = match (true) {
            isset($opts['json']) => $this->json($method, $uri, $opts['json'], $headers),
            $method === 'GET'    => $this->get($uri, $headers),
            default              => $this->call($method, $uri, $opts['form'] ?? [], [], [], $this->transformHeadersToServerVars($headers)),
        };

        $events = array_values(array_filter(array_map(fn ($l) => $l['e'] ?? null, $this->bufferLines())));

        return [$response, $events];
    }

    private function resetSensor(): void
    {
        foreach (glob($this->bufferDir . DIRECTORY_SEPARATOR . '*.jsonl') ?: [] as $file) {
            @unlink($file);
        }
        foreach (glob($this->bufferDir . '/shield/local/*') ?: [] as $file) {
            @unlink($file);
        }
        Cache::flush();
    }

    private static function short(string $uri, array $opts): string
    {
        $text = strlen($uri) > 90 ? substr($uri, 0, 60) . '…(' . strlen($uri) . ')' : $uri;
        foreach (['json', 'form', 'headers'] as $key) {
            if (isset($opts[$key])) {
                $body = json_encode($opts[$key], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                $text .= " {$key}=" . (strlen($body) > 70 ? substr($body, 0, 60) . '…' : $body);
            }
        }

        return $text;
    }
}
