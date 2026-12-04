<?php

namespace Qaify\Sentinel\Tests;

use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Qaify\Sentinel\Buffer;
use Qaify\Sentinel\Privacy;
use Qaify\Sentinel\Shield\Shield;
use Qaify\Sentinel\Shield\Store;

final class ShieldTest extends TestCase
{
    private const ATTACKER = '203.0.113.77';
    private const CLOUDFLARE = '104.16.1.1';

    private int $reached = 0;

    protected function defineRoutes($router): void
    {
        Route::get('/api/items', function () {
            $this->reached++;

            return ['ok' => true];
        });
        Route::post('/api/items', function () {
            $this->reached++;

            return ['ok' => true];
        });
        Route::post('/api/v1/auth/login', fn () => request('password') === 'benar'
            ? response()->json(['token' => 'x'])
            : response()->json(['message' => 'salah'], 401));
    }

    private function fromIp(string $ip = self::ATTACKER): static
    {
        return $this->withServerVariables(['REMOTE_ADDR' => $ip]);
    }

    private function hashOf(string $ip): string
    {
        return (new Privacy('qaify-sentinel:' . config('app.key')))->hash($ip);
    }

    private function store(): Store
    {
        return $this->app->make(Store::class);
    }

    /** @return list<array> kejadian di buffer (tanpa baris penghitung saja) */
    private function events(): array
    {
        return array_values(array_filter(array_map(fn ($l) => $l['e'] ?? null, $this->bufferLines())));
    }

    public function test_payload_yakin_jahat_ditolak_sebelum_controller(): void
    {
        $response = $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%20password%20FROM%20users');

        $response->assertForbidden()->assertHeader('X-Qaify-Shield', 'sqli.union')
            ->assertJsonPath('ref', substr($this->hashOf(self::ATTACKER), 0, 12));
        $this->assertSame(0, $this->reached);
        $event = $this->events()[0];
        $this->assertSame(['payload', 'sqli.union', 'blocked', 403], [$event['kind'], $event['rule'], $event['action'], $event['status']]);
        $this->assertStringNotContainsString('password', json_encode($event));
    }

    public function test_xss_hanya_ditolak_saat_ketat(): void
    {
        $this->fromIp()->get('/api/items?q=%3Cscript%3Ealert(1)%3C/script%3E')->assertOk();

        config(['sentinel.shield.strict' => true]);
        $this->fromIp()->get('/api/items?q=%3Cscript%3Ealert(1)%3C/script%3E')->assertForbidden();

        // ketat juga bisa datang dari kebijakan Qaify
        config(['sentinel.shield.strict' => false]);
        $this->store()->replace(['mode' => 'block', 'strict' => true, 'v' => 'v1', 'blocks' => []]);
        $this->fromIp()->get('/api/items?q=%3Cimg%20src=x%20onerror=alert(1)%3E')->assertForbidden();
    }

    public function test_probe_berkas_kritis_dijawab_404_tanpa_jejak_perisai(): void
    {
        $response = $this->fromIp()->get('/.env');

        $response->assertNotFound()->assertHeaderMissing('X-Qaify-Shield');
        $this->assertSame('Not Found', $response->getContent());
        $this->assertSame(['probe_path', 'path.env', 'blocked'], [$this->events()[0]['kind'], $this->events()[0]['rule'], $this->events()[0]['action']]);
    }

    public function test_pemindai_ditolak_tapi_scan_qaify_tidak(): void
    {
        $this->fromIp()->withHeader('User-Agent', 'sqlmap/1.7.2#stable')->get('/api/items')->assertForbidden()
            ->assertHeader('X-Qaify-Shield', 'ua.sqlmap');
        $this->fromIp()->withHeader('User-Agent', 'QaifyScanner/1.0')->get('/api/items')->assertOk();

        // UA Qaify palsu tetap kena aturan payload
        $this->fromIp()->withHeader('User-Agent', 'QaifyScanner/1.0')->get('/api/items?f=../../../../etc/passwd')->assertForbidden();
    }

    public function test_kill_switch_observe_dan_off(): void
    {
        config(['sentinel.mode' => 'observe']);
        $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%201')->assertOk();
        $this->assertSame('flagged', $this->events()[0]['action']);

        config(['sentinel.mode' => 'off']);
        $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%201')->assertOk();
        $this->assertArrayNotHasKey('action', $this->events()[1]);
        $this->assertSame(2, $this->reached);
    }

    public function test_kebijakan_qaify_observe_meloloskan(): void
    {
        $this->store()->replace(['mode' => 'observe', 'v' => 'v1']);

        $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%201')->assertOk();
        $this->assertSame('flagged', $this->events()[0]['action']);
    }

    public function test_blok_ip_bertingkat_write_lalu_full(): void
    {
        $hash = $this->hashOf(self::ATTACKER);
        $this->store()->replace(['mode' => 'block', 'v' => 'v1', 'blocks' => [['h' => $hash, 'exp' => time() + 600, 'lvl' => 'write', 'r' => 'brute_force']]]);

        // tingkat write: baca tetap boleh, login & tulis ditolak
        $this->fromIp()->get('/api/items')->assertOk();
        $this->fromIp()->post('/api/items')->assertForbidden()->assertHeader('X-Qaify-Shield', 'shield.ip');
        $this->fromIp()->postJson('/api/v1/auth/login', ['username' => 'budi', 'password' => 'benar'])->assertForbidden();
        // IP lain tidak terpengaruh
        $this->fromIp('198.51.100.20')->post('/api/items')->assertOk();

        $blocked = array_values(array_filter($this->events(), fn ($e) => ($e['action'] ?? null) === 'blocked'));
        $this->assertSame('blocked', $blocked[0]['kind']);
        $this->assertSame('shield.ip', $blocked[0]['rule']);

        $this->store()->replace(['mode' => 'block', 'v' => 'v2', 'blocks' => [['h' => $hash, 'exp' => time() + 600, 'lvl' => 'full']]]);
        $this->fromIp()->get('/api/items')->assertForbidden();

        // blok dibuka di Qaify → daftar kosong → shard dihapus
        $this->store()->replace(['mode' => 'block', 'v' => 'v3', 'blocks' => []]);
        $this->fromIp()->get('/api/items')->assertOk();
        $this->assertSame([], glob($this->bufferDir . '/shield/blocks/*.json'));
    }

    public function test_blok_kedaluwarsa_diabaikan(): void
    {
        $hash = $this->hashOf(self::ATTACKER);
        $this->store()->replace(['blocks' => [['h' => $hash, 'exp' => time() - 1, 'lvl' => 'full']]]);
        $this->assertNull($this->store()->block($hash));

        // sudah tertulis lalu lewat waktunya
        $this->store()->replace(['blocks' => [['h' => $hash, 'exp' => time() + 5, 'lvl' => 'full']]]);
        $this->assertNull($this->store()->block($hash, time() + 10));
    }

    public function test_allowlist_tidak_pernah_diblokir(): void
    {
        config(['sentinel.allow' => '203.0.113.0/24, 192.0.2.9']);
        $this->app->forgetInstance(\Qaify\Sentinel\Shield\Network::class);
        $this->app->forgetInstance(Shield::class);
        $this->app->forgetInstance(\Qaify\Sentinel\Http\Middleware\Observe::class);

        $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%201')->assertOk();
    }

    public function test_pengecualian_dari_qaify_melewati_blok_hukuman_dan_throttle_ip_tapi_payload_tetap(): void
    {
        config(['sentinel.shield.login_max_per_ip' => 2, 'sentinel.shield.penalty_write_after' => 2]);
        $hash = $this->hashOf(self::ATTACKER);
        $this->store()->replace(['mode' => 'block', 'v' => 'v1', 'blocks' => [['h' => $hash, 'exp' => time() + 600, 'lvl' => 'full']], 'allow' => [$hash, 'bukan-hash']]);

        $this->assertTrue($this->store()->allowed($hash));
        $this->fromIp()->get('/api/items')->assertOk();
        foreach (['a', 'b', 'c'] as $user) {
            $this->fromIp()->postJson('/api/v1/auth/login', ['username' => $user, 'password' => 'x'])->assertUnauthorized();
        }
        $this->fromIp()->get('/.env')->assertNotFound();
        $this->fromIp()->get('/.git/HEAD')->assertNotFound();
        $this->fromIp()->post('/api/items')->assertOk(); // tanpa kotak hukuman lokal
        $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%201')->assertForbidden();

        // pengecualian dicabut di Qaify → blok kembali berlaku, shard allow dihapus
        $this->store()->replace(['mode' => 'block', 'v' => 'v2', 'blocks' => [['h' => $hash, 'exp' => time() + 600, 'lvl' => 'full']]]);
        $this->assertFalse($this->store()->allowed($hash));
        $this->fromIp()->get('/api/items')->assertForbidden();
        $this->assertSame([], glob($this->bufferDir . '/shield/allow/*.json'));
    }

    public function test_ip_cloudflare_tidak_diblokir_per_ip_tapi_payload_tetap(): void
    {
        $hash = $this->hashOf(self::CLOUDFLARE);
        $this->store()->replace(['blocks' => [['h' => $hash, 'exp' => time() + 600, 'lvl' => 'full']]]);

        $this->fromIp(self::CLOUDFLARE)->get('/api/items')->assertOk();
        $this->fromIp(self::CLOUDFLARE)->get('/api/items?id=1%20UNION%20SELECT%201')->assertForbidden();
        $this->assertTrue($this->store()->proxySeen());
    }

    public function test_throttle_login_per_akun_dan_reset_setelah_berhasil(): void
    {
        config(['sentinel.shield.login_max_per_subject' => 3]);

        foreach (['203.0.113.1', '203.0.113.2', '203.0.113.3'] as $ip) {
            $this->fromIp($ip)->postJson('/api/v1/auth/login', ['username' => 'budi', 'password' => 'salah'])->assertUnauthorized();
        }
        $this->fromIp('198.51.100.4')->postJson('/api/v1/auth/login', ['username' => 'budi', 'password' => 'salah'])
            ->assertStatus(429)->assertHeader('Retry-After', '600')->assertHeader('X-Qaify-Shield', 'login.throttle_account');
        // akun lain tidak terpengaruh
        $this->fromIp('198.51.100.4')->postJson('/api/v1/auth/login', ['username' => 'sari', 'password' => 'salah'])->assertUnauthorized();
    }

    public function test_throttle_login_per_ip(): void
    {
        config(['sentinel.shield.login_max_per_ip' => 2]);

        $this->fromIp()->postJson('/api/v1/auth/login', ['username' => 'a', 'password' => 'x'])->assertUnauthorized();
        $this->fromIp()->postJson('/api/v1/auth/login', ['username' => 'b', 'password' => 'x'])->assertUnauthorized();
        $this->fromIp()->postJson('/api/v1/auth/login', ['username' => 'c', 'password' => 'benar'])->assertStatus(429);
        // login dari IP lain yang sah tetap jalan
        $this->fromIp('198.51.100.4')->postJson('/api/v1/auth/login', ['username' => 'c', 'password' => 'benar'])->assertOk();
    }

    public function test_kotak_hukuman_lokal_setelah_pelanggaran_berulang(): void
    {
        config(['sentinel.shield.penalty_write_after' => 2, 'sentinel.shield.penalty_full_after' => 4]);

        $this->fromIp()->get('/.env')->assertNotFound();
        $this->fromIp()->get('/.git/HEAD')->assertNotFound();
        // tingkat write: baca lolos, tulis ditolak
        $this->fromIp()->get('/api/items')->assertOk();
        $this->fromIp()->post('/api/items')->assertForbidden()->assertHeader('X-Qaify-Shield', 'shield.penalty');

        $this->fromIp()->get('/.aws/credentials')->assertNotFound();
        $this->fromIp()->withHeader('User-Agent', 'nikto')->get('/api/items')->assertForbidden();
        $this->fromIp()->get('/api/items')->assertForbidden()->assertHeader('X-Qaify-Shield', 'shield.penalty');
    }

    public function test_berkas_perisai_rusak_meloloskan_request(): void
    {
        @mkdir($this->bufferDir . '/shield/blocks', 0775, true);
        @mkdir($this->bufferDir . '/shield/local', 0775, true);
        file_put_contents($this->bufferDir . '/shield/blocks/' . substr($this->hashOf(self::ATTACKER), 0, 2) . '.json', '{rusak');
        file_put_contents($this->bufferDir . '/shield/policy.json', 'bukan json');
        file_put_contents($this->bufferDir . '/shield/local/' . $this->hashOf(self::ATTACKER), 'sampah');

        $this->fromIp()->post('/api/items')->assertOk();
        // kebijakan rusak = mode default (block): payload tetap ditolak
        $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%201')->assertForbidden();
    }

    public function test_buffer_tidak_bisa_ditulis_perisai_tetap_jalan(): void
    {
        config(['sentinel.buffer_path' => '/dev/null/tidak-bisa']);
        foreach ([Buffer::class, Store::class, Shield::class, \Qaify\Sentinel\Http\Middleware\Observe::class] as $class) {
            $this->app->forgetInstance($class);
        }

        $this->fromIp()->get('/api/items')->assertOk();
        $this->fromIp()->get('/api/items?id=1%20UNION%20SELECT%201')->assertForbidden();
    }

    public function test_flush_menerapkan_keputusan_dari_balasan_qaify(): void
    {
        $hash = $this->hashOf(self::ATTACKER);
        $this->app->make(Buffer::class)->append(200, null, time() - 120);
        Http::fake(['qaify.test/*' => Http::response(['data' => ['accepted' => 0, 'shield' => [
            'mode' => 'block', 'strict' => false, 'v' => 'abc123',
            'blocks' => [['h' => $hash, 'exp' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600), 'lvl' => 'full', 'r' => 'payload_attack']],
        ]]], 202)]);

        $this->artisan('sentinel:flush')->assertSuccessful();

        $this->assertSame('full', $this->store()->block($hash)['level']);
        $this->fromIp()->get('/api/items')->assertForbidden();

        // kiriman berikutnya membawa versi yang sudah dipegang → Qaify tidak perlu mengirim ulang
        Http::fake(['qaify.test/*' => Http::response(['data' => ['accepted' => 0]], 202)]);
        $this->app->make(Buffer::class)->append(200, null, time() - 60);
        $this->artisan('sentinel:flush')->assertSuccessful();
        Http::assertSent(fn (ClientRequest $r) => ($r['sensor']['shield'] ?? null) === 'abc123' && $r['sensor']['mode'] === 'block');
        // balasan tanpa shield = keputusan lama tetap berlaku
        $this->assertNotNull($this->store()->block($hash));
    }
}
