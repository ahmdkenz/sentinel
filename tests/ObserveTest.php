<?php

namespace Qaify\Sentinel\Tests;

use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Route;
use RuntimeException;

final class ObserveTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::post('/api/v1/auth/login', fn () => response()->json(['message' => 'salah'], 401));
        Route::get('/api/items', fn () => ['ok' => true]);
        Route::get('/boom', fn () => throw new RuntimeException('x'));
        Route::get('/up', fn () => 'ok');
        Route::post('/api/admin/users', fn () => ['ok' => true]);
    }

    public function test_request_normal_hanya_penghitung(): void
    {
        $this->get('/api/items?page=2')->assertOk();

        $this->assertSame([['s' => 200]], $this->bufferLines());
    }

    public function test_login_gagal_tanpa_ip_mentah_maupun_username(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.77'])
            ->postJson('/api/v1/auth/login', ['username' => 'budi', 'password' => 'rahasia'])->assertUnauthorized();

        $line = $this->bufferLines()[0];
        $this->assertSame('auth_failed', $line['e']['kind']);
        $this->assertSame('203.0.113.0/24', $line['e']['ip_prefix']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $line['e']['subject_hash']);
        $raw = json_encode($line);
        $this->assertStringNotContainsString('203.0.113.77', $raw);
        $this->assertStringNotContainsString('budi', $raw);
        $this->assertStringNotContainsString('rahasia', $raw);
    }

    public function test_payload_tanpa_query_terkirim(): void
    {
        // mode pantau: payload lolos ke aplikasi (severity high karena dijawab 2xx) dan ditandai flagged
        config(['sentinel.mode' => 'observe']);
        $this->get('/api/items?id=1%20UNION%20SELECT%20password%20FROM%20users')->assertOk();

        $line = $this->bufferLines()[0];
        $this->assertSame('payload', $line['e']['kind']);
        $this->assertSame('high', $line['e']['severity']);
        $this->assertSame('flagged', $line['e']['action']);
        $this->assertSame('/api/items', $line['e']['path']);
        $this->assertStringNotContainsString('password', json_encode($line));
    }

    public function test_token_scan_qaify_dikirim_sebagai_hash_dan_nilai_rusak_diabaikan(): void
    {
        config(['sentinel.mode' => 'observe']);
        $token = str_repeat('a', 64);
        $this->withHeaders(['User-Agent' => 'QaifyScanner/1.0', 'X-Qaify-Scan' => $token])
            ->get('/api/items?id=1%20UNION%20SELECT%20password%20FROM%20users')->assertOk();
        $this->withHeaders(['User-Agent' => 'QaifyScanner/1.0', 'X-Qaify-Scan' => 'bukan-token'])
            ->get('/api/items?id=1%20UNION%20SELECT%20password%20FROM%20users')->assertOk();

        [$tagged, $forged] = $this->bufferLines();
        $this->assertSame(hash('sha256', $token), $tagged['e']['scan_tag']);
        $this->assertStringNotContainsString($token, json_encode($tagged));
        $this->assertArrayNotHasKey('scan_tag', $forged['e']);
    }

    public function test_error_aplikasi_dicatat_dan_sensor_tidak_mengganggu(): void
    {
        $this->get('/boom')->assertStatus(500);
        $this->assertSame('server_error', $this->bufferLines()[0]['e']['kind']);

        // buffer tidak bisa ditulis → request tetap normal
        config(['sentinel.buffer_path' => '/dev/null/tidak-bisa']);
        $this->app->forgetInstance(\Qaify\Sentinel\Buffer::class);
        $this->get('/api/items')->assertOk();
    }

    public function test_path_diabaikan_dan_sensor_mati_tanpa_token(): void
    {
        $this->get('/up')->assertOk();
        config(['sentinel.token' => null]);
        $this->get('/api/items?q=%3Cscript%3E')->assertOk();

        $this->assertSame([], $this->bufferLines());
    }

    public function test_body_json_diperiksa_tanpa_isi_maupun_field_rahasia(): void
    {
        config(['sentinel.mode' => 'observe']);
        $this->postJson('/api/admin/users', ['filter' => ['nama' => "x' UNION SELECT password FROM users--"]])->assertOk();
        // field sandi dilewati: sandi yang kebetulan mirip payload tidak pernah membuat login pengguna ditolak
        $this->postJson('/api/admin/users', ['username' => 'budi', 'password' => "a'; DROP TABLE x--"])->assertOk();

        $events = array_values(array_filter(array_map(fn ($l) => $l['e'] ?? null, $this->bufferLines())));
        $this->assertCount(1, $events);
        $this->assertSame(['payload', 'sqli.union', 'flagged'], [$events[0]['kind'], $events[0]['rule'], $events[0]['action']]);
        $this->assertStringNotContainsString('UNION', json_encode($events));
    }

    public function test_body_bisa_dimatikan(): void
    {
        config(['sentinel.inspect_body' => false]);
        $this->postJson('/api/admin/users', ['q' => '1 UNION SELECT 1'])->assertOk();

        $this->assertSame([['s' => 200]], $this->bufferLines());
    }

    public function test_banyak_404_dari_satu_ip_jadi_kejadian_pemindai(): void
    {
        config(['sentinel.scanner_404_per_minute' => 5]);
        for ($i = 0; $i < 8; $i++) {
            $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.9'])->get("/tidak-ada-{$i}")->assertNotFound();
        }
        // IP lain di bawah ambang
        $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.2'])->get('/tidak-ada')->assertNotFound();

        $events = array_values(array_filter(array_map(fn ($l) => $l['e'] ?? null, $this->bufferLines())));
        $this->assertCount(1, $events, 'sekali per menit per IP');
        $this->assertSame(['scanner', 'behavior.404_burst', '203.0.113.0/24'], [$events[0]['kind'], $events[0]['rule'], $events[0]['ip_prefix']]);
    }

    public function test_ipv6_satu_64_dihitung_satu_ip(): void
    {
        foreach (['2001:db8:85a3:8d3::1', '2001:db8:85a3:8d3:ffff::99', '2001:db8:85a3:8d4::1'] as $ip) {
            $this->withServerVariables(['REMOTE_ADDR' => $ip])
                ->postJson('/api/v1/auth/login', ['username' => 'budi', 'password' => 'x'])->assertUnauthorized();
        }

        $hashes = array_map(fn ($l) => $l['e']['ip_hash'], $this->bufferLines());
        $this->assertSame($hashes[0], $hashes[1]);
        $this->assertNotSame($hashes[0], $hashes[2]);
    }

    public function test_proxy_privat_tanpa_trustproxies_ditandai(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.7'])->get('/api/items')->assertOk();
        $this->assertTrue($this->app->make(\Qaify\Sentinel\Shield\Store::class)->proxySeen());
    }

    public function test_ip_privat_tanpa_proxy_tidak_ditandai(): void
    {
        $this->withServerVariables(['REMOTE_ADDR' => '10.0.0.5'])->get('/api/items')->assertOk();
        $this->assertFalse($this->app->make(\Qaify\Sentinel\Shield\Store::class)->proxySeen());
    }

    public function test_admin_dari_ip_baru(): void
    {
        $admin = new class extends User {
            protected $guarded = [];
            public function hasRole($roles): bool { return in_array('ADMIN', (array) $roles, true); }
        };
        $admin->forceFill(['id' => 7]);

        $this->actingAs($admin)->withServerVariables(['REMOTE_ADDR' => '203.0.113.10'])->post('/api/admin/users')->assertOk();
        $this->actingAs($admin)->withServerVariables(['REMOTE_ADDR' => '203.0.113.10'])->post('/api/admin/users')->assertOk();
        $this->actingAs($admin)->withServerVariables(['REMOTE_ADDR' => '198.51.100.20'])->post('/api/admin/users')->assertOk();

        $events = array_values(array_filter(array_map(fn ($l) => $l['e'] ?? null, $this->bufferLines())));
        $this->assertCount(1, $events);
        $this->assertSame('admin_new_ip', $events[0]['kind']);
        $this->assertSame('198.51.100.0/24', $events[0]['ip_prefix']);
    }
}
