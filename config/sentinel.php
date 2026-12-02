<?php

return [
    // Sensor aktif hanya bila URL + token terisi (token dibuat di Qaify → SOC → aplikasi → Domain & Sensor)
    'enabled' => env('QAIFY_SENTINEL_ENABLED', true),
    'url'     => env('QAIFY_SENTINEL_URL'),
    'token'   => env('QAIFY_SENTINEL_TOKEN'),

    // Middleware global didaftarkan otomatis; false = daftarkan sendiri Qaify\Sentinel\Http\Middleware\Observe
    'register_middleware' => true,

    // Endpoint login (pola Request::is). Login gagal = 401/403/429, 422 dengan error pada login_fields (Fortify/Breeze
    // JSON), atau redirect dengan error sesi pada login_fields (form web)
    'login_paths' => ['api/*/auth/login', 'api/auth/login', 'api/login', 'api/*/login', 'auth/login', 'login', '*/login', 'oauth/token'],
    // Field username yang di-HMAC (subject_hash) untuk mendeteksi credential stuffing; nilainya tidak dikirim
    'login_fields' => ['username', 'email'],

    // Body POST/PUT/PATCH/DELETE (JSON, form, field teks multipart) ikut diperiksa aturan payload. Isinya tidak pernah
    // dikirim ke Qaify (hanya id aturan). Batas byte yang diperiksa per request; field rahasia (pola Str::is) dilewati.
    'inspect_body'     => (bool) env('QAIFY_SENTINEL_INSPECT_BODY', true),
    'body_max_bytes'   => 32768,
    'body_skip_fields' => ['*password*', '*passwd*', '*secret*', '*token*', 'otp', 'pin', 'cvv', '*api_key*', '*apikey*', 'card_number'],

    // Pemindai dengan user-agent samaran: 404 sebanyak ini dari satu IP dalam 1 menit = kejadian scanner (0 = mati)
    'scanner_404_per_minute' => 30,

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
