<?php

namespace Qaify\Sentinel\Shield;

use Throwable;

/**
 * Keputusan Perisai di disk (tanpa Redis / DB, aman untuk shared hosting), di {buffer_path}/shield/:
 * - policy.json: {"mode":"block|observe","strict":bool,"v":"…"} dari Qaify (balasan batch / heartbeat);
 * - blocks/{xx}.json: blok IP dari Qaify, dipecah per 2 karakter awal ip_hash (256 shard) → tiap request
 *   cukup membaca satu berkas kecil, bukan seluruh daftar: {"<ip_hash>": [exp_unix, "write|full", "rule"]};
 * - allow/{xx}.json: IP yang dikecualikan pemilik aplikasi di Qaify (usulan Penjaga AI yang disetujui, 0.4.0+),
 *   dipecah seperti blocks: {"<ip_hash>": 1}; tidak diblokir / dihukum / di-throttle per IP;
 * - local/{ip_hash}: kotak hukuman lokal (pelanggaran berulang dalam request yang sama-sama ditolak), "lvl exp".
 * Semua tulisan atomik (tmp + rename): request yang membaca bersamaan tidak pernah melihat berkas setengah jadi.
 */
final class Store
{
    public const LEVEL_WRITE = 'write';
    public const LEVEL_FULL = 'full';

    public function __construct(private readonly string $dir) {}

    /** @return array{mode: ?string, strict: bool, v: ?string} */
    public function policy(): array
    {
        $data = $this->readJson($this->dir . '/policy.json');

        return [
            'mode'   => in_array($data['mode'] ?? null, ['block', 'observe'], true) ? $data['mode'] : null,
            'strict' => (bool) ($data['strict'] ?? false),
            'v'      => isset($data['v']) && is_string($data['v']) ? $data['v'] : null,
        ];
    }

    /** @return array{level: string, exp: int, rule: string}|null blok aktif dari Qaify untuk IP ini */
    public function block(string $ipHash, ?int $now = null): ?array
    {
        $entry = $this->readJson($this->shardFile($ipHash))[$ipHash] ?? null;
        if (! is_array($entry) || count($entry) < 2) {
            return null;
        }
        [$exp, $level] = $entry;
        if (! is_int($exp) || $exp <= ($now ?? time()) || ! in_array($level, [self::LEVEL_WRITE, self::LEVEL_FULL], true)) {
            return null;
        }

        return ['level' => $level, 'exp' => $exp, 'rule' => is_string($entry[2] ?? null) ? $entry[2] : 'shield.ip'];
    }

    /** IP ini dikecualikan pemilik aplikasi (policy.allow dari Qaify)? */
    public function allowed(string $ipHash): bool
    {
        return isset($this->readJson($this->dir . '/allow/' . substr($ipHash, 0, 2) . '.json')[$ipHash]);
    }

    /**
     * Ganti seluruh keputusan dari Qaify. Shard yang tidak lagi berisi dihapus (blok dibuka / kedaluwarsa).
     *
     * @param array{mode?: ?string, strict?: bool, v?: ?string, blocks?: list<array{h: string, exp: int|string, lvl?: string, r?: string}>, allow?: list<string>} $shield
     */
    public function replace(array $shield, ?int $now = null): void
    {
        $this->replaceAllow((array) ($shield['allow'] ?? []));

        $now ??= time();
        $shards = [];
        foreach ((array) ($shield['blocks'] ?? []) as $b) {
            $hash = is_array($b) ? (string) ($b['h'] ?? '') : '';
            $exp = is_array($b) ? self::timestamp($b['exp'] ?? null) : null;
            if (! preg_match('/^[a-f0-9]{64}$/', $hash) || $exp === null || $exp <= $now) {
                continue;
            }
            $level = ($b['lvl'] ?? null) === self::LEVEL_FULL ? self::LEVEL_FULL : self::LEVEL_WRITE;
            $rule = isset($b['r']) && preg_match('/^[a-z0-9_.:-]{1,40}$/', (string) $b['r']) ? (string) $b['r'] : 'shield.ip';
            $shards[substr($hash, 0, 2)][$hash] = [$exp, $level, $rule];
        }

        $blocksDir = $this->dir . '/blocks';
        $this->ensureDir($blocksDir);
        foreach (glob($blocksDir . '/*.json') ?: [] as $file) {
            if (! isset($shards[basename($file, '.json')])) {
                @unlink($file);
            }
        }
        foreach ($shards as $prefix => $entries) {
            $this->writeAtomic("{$blocksDir}/{$prefix}.json", json_encode($entries, JSON_UNESCAPED_SLASHES));
        }

        $this->writeAtomic($this->dir . '/policy.json', json_encode([
            'mode'   => in_array($shield['mode'] ?? null, ['block', 'observe'], true) ? $shield['mode'] : null,
            'strict' => (bool) ($shield['strict'] ?? false),
            'v'      => isset($shield['v']) ? substr((string) $shield['v'], 0, 64) : null,
        ]));
    }

    /** @param list<mixed> $hashes daftar pengecualian lengkap; shard yang tidak lagi berisi dihapus */
    private function replaceAllow(array $hashes): void
    {
        $shards = [];
        foreach (array_slice($hashes, 0, 5000) as $hash) {
            if (is_string($hash) && preg_match('/^[a-f0-9]{64}$/', $hash)) {
                $shards[substr($hash, 0, 2)][$hash] = 1;
            }
        }
        $dir = $this->dir . '/allow';
        if ($shards === [] && ! is_dir($dir)) {
            return;
        }
        $this->ensureDir($dir);
        foreach (glob($dir . '/*.json') ?: [] as $file) {
            if (! isset($shards[basename($file, '.json')])) {
                @unlink($file);
            }
        }
        foreach ($shards as $prefix => $entries) {
            $this->writeAtomic("{$dir}/{$prefix}.json", json_encode($entries, JSON_UNESCAPED_SLASHES));
        }
    }

    /** @return string|null tingkat kotak hukuman lokal yang masih berlaku */
    public function penalty(string $ipHash, ?int $now = null): ?string
    {
        $raw = @file_get_contents($this->dir . '/local/' . $ipHash);
        if (! is_string($raw) || ! preg_match('/^(write|full) (\d+)$/', trim($raw), $m)) {
            return null;
        }

        return (int) $m[2] > ($now ?? time()) ? $m[1] : null;
    }

    public function setPenalty(string $ipHash, string $level, int $seconds, ?int $now = null): void
    {
        if (! preg_match('/^[a-f0-9]{64}$/', $ipHash)) {
            return;
        }
        $dir = $this->dir . '/local';
        $this->ensureDir($dir);
        $this->writeAtomic("{$dir}/{$ipHash}", $level . ' ' . (($now ?? time()) + $seconds));
    }

    /** Hapus kotak hukuman lokal yang sudah lewat. @return int berkas dihapus */
    public function purgePenalties(?int $now = null): int
    {
        $deleted = 0;
        foreach (glob($this->dir . '/local/*') ?: [] as $file) {
            $raw = @file_get_contents($file);
            if ((! is_string($raw) || ! preg_match('/ (\d+)$/', trim($raw), $m) || (int) $m[1] <= ($now ?? time())) && @unlink($file)) {
                $deleted++;
            }
        }

        return $deleted;
    }

    /** $request->ip() berada di rentang proxy/CDN = TrustProxies belum benar; dicatat paling sering 1× per menit. */
    public function markProxySeen(?int $now = null): void
    {
        $file = $this->dir . '/.proxy_seen';
        $mtime = @filemtime($file);
        if ($mtime !== false && ($now ?? time()) - $mtime < 60) {
            return;
        }
        $this->ensureDir($this->dir);
        @touch($file, $now ?? time());
    }

    /** IP proxy terlihat dalam 1 jam terakhir? */
    public function proxySeen(?int $now = null): bool
    {
        $mtime = @filemtime($this->dir . '/.proxy_seen');

        return $mtime !== false && ($now ?? time()) - $mtime < 3600;
    }

    private function shardFile(string $ipHash): string
    {
        return $this->dir . '/blocks/' . substr($ipHash, 0, 2) . '.json';
    }

    private function readJson(string $file): array
    {
        $raw = is_file($file) ? @file_get_contents($file) : false;
        $data = is_string($raw) ? json_decode($raw, true) : null;

        return is_array($data) ? $data : [];
    }

    private function writeAtomic(string $file, string|false $content): void
    {
        if ($content === false) {
            return;
        }
        try {
            $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
            if (@file_put_contents($tmp, $content) !== false && ! @rename($tmp, $file)) {
                @unlink($tmp);
            }
        } catch (Throwable) {
            // disk penuh / izin: keputusan lama tetap berlaku
        }
    }

    private function ensureDir(string $dir): void
    {
        if (! is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
    }

    private static function timestamp(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value;
        }
        if (is_string($value) && $value !== '') {
            $t = strtotime($value);

            return $t === false ? null : $t;
        }

        return null;
    }
}
