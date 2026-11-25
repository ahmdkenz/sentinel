<?php

return [
    // Sensor aktif hanya bila URL + token terisi (token dibuat di Qaify → SOC → aplikasi → Domain & Sensor)
    'enabled' => env('QAIFY_SENTINEL_ENABLED', true),
    'url'     => env('QAIFY_SENTINEL_URL'),
    'token'   => env('QAIFY_SENTINEL_TOKEN'),

    // Middleware global didaftarkan otomatis; false = daftarkan sendiri Qaify\Sentinel\Http\Middleware\Observe
    'register_middleware' => true,

    // Endpoint login (pola Request::is): 401/403/429 di sini = login gagal
    'login_paths' => ['api/*/auth/login', 'api/auth/login', 'login'],
    // Field username yang di-HMAC (subject_hash) untuk mendeteksi credential stuffing; nilainya tidak dikirim
    'login_fields' => ['username', 'email'],

    // Admin beraksi dari IP baru: null = $user->hasRole('ADMIN') bila tersedia. Bisa diganti callable / "Class@method".
    'admin_check' => null,
    'admin_roles' => ['ADMIN'],

    // Tidak dicatat sama sekali (healthcheck, broadcasting)
    'ignore_paths' => ['up', 'health', 'healthz', 'broadcasting/auth'],

    // Kejadian berbasis status (401/403/429/5xx di luar login) ikut dikirim sebagai kejadian; penghitung trafik selalu dikirim
    'status_events' => true,

    // Perisai (Shield): menolak serangan sebelum masuk controller.
    // block = tolak · observe = hanya catat "akan diblokir" (kill switch bila ada salah blokir) · off = perisai mati.
    // Mode efektif = paling longgar antara nilai ini dan setelan di Qaify (SOC → aplikasi → Perisai).
    'mode' => env('QAIFY_SENTINEL_MODE', 'block'),

    // IP / CIDR yang tidak pernah diblokir (kantor, VPN admin), pisahkan dengan koma: "203.0.113.0/24,198.51.100.7"
    'allow' => env('QAIFY_SENTINEL_ALLOW', ''),

    'shield' => [
        // true = payload XSS / sqli.boolean / SSTI ikut ditolak (lebih rawan false positive); bisa juga dari Qaify
        'strict' => (bool) env('QAIFY_SENTINEL_STRICT', false),
        // throttle login lokal (tanpa menunggu Qaify): gagal login per IP / per akun dalam jendela → 429
        'login_window_minutes'  => 10,
        'login_max_per_ip'      => 20,
        'login_max_per_subject' => 10,
        // kotak hukuman lokal: request yang ditolak berulang dari satu IP dalam jendela → blok IP sementara
        'penalty_window_minutes' => 10,
        'penalty_write_after'    => 5,
        'penalty_full_after'     => 20,
        'penalty_minutes'        => 30,
        // proxy / load balancer selain Cloudflare (CIDR): tidak pernah diblokir per-IP
        'proxy_ranges' => [],
    ],

    // Buffer berkas per menit (tanpa Redis / queue); flush tiap menit lewat scheduler
    'buffer_path'      => storage_path('framework/sentinel'),
    'max_file_bytes'   => 1024 * 1024,
    'max_files_per_flush' => 20,
    'max_age_hours'    => 24,
    'timeout'          => 5,
    'schedule'         => true,
];
