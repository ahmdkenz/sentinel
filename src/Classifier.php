<?php

namespace Qaify\Sentinel;

/**
 * Menggolongkan satu request/respons. Yang diperiksa: path, tiap kunci/nilai query, body (JSON/form, dibatasi) dan
 * header (khusus Log4Shell); yang dikirim ke Qaify hanya id aturan, bukan teks yang cocok.
 * Urutan: login gagal → payload → probe berkas → pemindai → status.
 *
 * Aturan payload dicocokkan pada teks yang sudah dinormalkan (decode URL berulang, entitas HTML, komentar SQL
 * dibuang, lookup Log4Shell bersarang diurai). Aturan berakhiran "_weak" hanya ditolak Perisai dalam mode ketat.
 */
final class Classifier
{
    /** id aturan → [regex, severity dasar] — diperiksa per bagian request yang sudah dinormalkan */
    public const PAYLOADS = [
        'log4shell'      => ['/\$\{\s*jndi\s*:/i', 'high'],
        'rce.shell'      => ['/(?:[;|\n`]|&&|\$\()\s*(?:(?:cat|head|tail|more|less|nl|tac)\s+[\/~.]|(?:wget|curl)\s+(?:-\S+\s+)*(?:https?:|ftp:|\/\/|\d{1,3}\.\d)|(?:bash|sh|zsh|dash|ksh)(?:\s+-[a-z]|\s*$|\s*[;|&`)])|(?:nc|ncat|netcat|telnet)\s+(?:-\S+\s+)*[\w.-]+\s+\d{2,5}|(?:whoami|uname|ifconfig|ipconfig|systeminfo)\b|net\s+user\b|id(?:\s+-[a-z]|\s*[`)])|(?:ping|nslookup|dig)\s+(?:-[a-z]\s+\d+\s+)?(?:-\S+\s+)*[\w-]+(?:\.[\w-]+)+|(?:python[23]?|perl|php|ruby|node)\s+-[a-z]+\s|powershell\b|(?:rm|chmod|chown)\s+-[a-z]+\s+[\/~.])/i', 'high'],
        'sqli.union'     => ['/\bunion(?:\s|\+|\()+(?:(?:all|distinct)(?:\s|\+|\()+)?\(?\s*select\b/i', 'medium'],
        'sqli.time'      => ['/\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d+(?:\.\d+)?\s*[),]|waitfor\s+delay\s+\'|\bdbms_lock\.sleep\s*\(|\brandomblob\s*\(\s*\d{6,}/i', 'medium'],
        'sqli.boolean'   => ['/(?:\'|")\s*(?:or|and|xor|\|\||&&)\s*(?:\'|"|\d)[^&]{0,20}?(?:=|like\b|<|>)|\b(?:or|and)\s+\d+\s*(?:=|<>|!=|<=|>=|<|>)\s*\d+|\'\s*(?:--(?:\s|-|$)|\#)|\'\s*\|\|\s*\'|\'\s*(?:or|and)\s+(?:true|false|not)\b/i', 'medium'],
        'sqli.stacked'   => ['/;\s*(?:drop\s+(?:table|database|schema|view)\b|truncate\s+(?:table\s+)?\w|insert\s+into\s+\w|update\s+\w+\s+set\s+\w|delete\s+from\s+\w|alter\s+table\b|create\s+(?:table|user)\b|exec(?:ute)?\s+(?:xp_|sp_|master)|shutdown\b)/i', 'medium'],
        'xss.script'     => ['/<\s*script\b|<\s*\/\s*script\s*>/i', 'medium'],
        'xss.event'      => ['/<[a-z!\/][^>]*?[\s\/"\'](?:on[a-z]{3,})\s*=/i', 'medium'],
        'xss.js_uri'     => ['/(?:j[\t\n\r]*a[\t\n\r]*v[\t\n\r]*a[\t\n\r]*s[\t\n\r]*c[\t\n\r]*r[\t\n\r]*i[\t\n\r]*p[\t\n\r]*t|vbscript)\s*:\s*[a-z(\/]|\bdata\s*:\s*text\/html/i', 'medium'],
        'lfi.sensitive'  => ['/\/etc\/(?:passwd|shadow|hosts|group|issue|hostname)\b|\/proc\/self\/(?:environ|cmdline|fd|maps|status)|[\\\\\/]windows[\\\\\/]+win\.ini|boot\.ini|[\\\\\/]\.ssh\/(?:id_[a-z0-9]+|authorized_keys|known_hosts)|web-inf[\\\\\/]+web\.xml|\/var\/log\/(?:apache2|nginx|httpd)\//i', 'medium'],
        'path.traversal' => ['/(?:\.\.[\\\\\/]){4,}|(?:\.\.[\\\\\/]|\.\.;\/|\.{3,}[\\\\\/]{2})+[\w.\\\\\/-]{0,60}?(?:\.env\b|\.git\b|\.ssh\b|\.aws\b|\.ht(?:access|passwd)\b|etc[\\\\\/]|proc[\\\\\/]|windows[\\\\\/]|win\.ini|boot\.ini|web-inf|wp-config|storage[\\\\\/]|vendor[\\\\\/]|bootstrap[\\\\\/]|database[\\\\\/]|composer\.(?:json|lock)|artisan\b|id_rsa)|(?:\.{3,}[\\\\\/]{2}){2,}|(?:\.\.;\/){2,}/i', 'medium'],
        'php.wrapper'    => ['/\b(?:php|phar|expect|zip|glob|zlib|ssh2|rar|ogg)\:\/\/|\bdata:\/\/|\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|create_function|call_user_func)\s*\(\s*(?:\$|["\']|base64_decode|gzinflate|str_rot13|chr\s*\()|\bbase64_decode\s*\(\s*["\'$]/i', 'medium'],
        'ssti'           => ['/\{\{\s*\d+\s*[*+]\s*[\'"]?\d+[\'"]?\s*\}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}|\{\{[^}]{0,80}?(?:__class__|__globals__|__mro__|__subclasses__|__builtins__|_self\.env|constructor\.constructor|\.getClass\(|lipsum|cycler)|\{\{\s*(?:config|self|request)\b|<%=?\s*\d+\s*[*+]\s*\d+\s*%>|#\{\s*\d+\s*[*+]\s*\d+\s*\}|\$\{\s*(?:T\s*\(|Runtime\b|java\.lang)/i', 'medium'],
        // perintah tunggal tanpa argumen setelah pemisah (`;id`): bisa juga teks biasa → hanya ditolak saat mode ketat
        'rce.shell_weak' => ['/(?:;|&&|\|\||\n)\s*(?:id|ls|pwd|env|ver|set)\s*$/i', 'medium'],
    ];

    /**
     * Varian untuk body: teks bebas (tiket, catatan, artikel markdown) wajar berisi baris baru dan `kode` dalam
     * backtick, jadi keduanya bukan pemisah perintah di sini. Backtick hanya dihitung bila membungkus perintah recon.
     */
    public const BODY_RULES = [
        'rce.shell' => '/`\s*(?:id|whoami|uname|hostname|ifconfig)\s*`|(?:[;|]|&&|\$\()\s*(?:(?:cat|head|tail|more|less|nl|tac)\s+[\/~.]|(?:wget|curl)\s+(?:-\S+\s+)*(?:https?:|ftp:|\/\/|\d{1,3}\.\d)|(?:bash|sh|zsh|dash|ksh)(?:\s+-[a-z]|\s*$|\s*[;|&`)])|(?:nc|ncat|netcat|telnet)\s+(?:-\S+\s+)*[\w.-]+\s+\d{2,5}|(?:whoami|uname|ifconfig|ipconfig|systeminfo)\b|net\s+user\b|id(?:\s+-[a-z]|\s*[`)])|(?:ping|nslookup|dig)\s+(?:-[a-z]\s+\d+\s+)?(?:-\S+\s+)*[\w-]+(?:\.[\w-]+)+|(?:python[23]?|perl|php|ruby|node)\s+-[a-z]+\s|powershell\b|(?:rm|chmod|chown)\s+-[a-z]+\s+[\/~.])/i',
    ];

    /** path sensitif yang biasa dipindai bot (tanpa / di depan) */
    public const PROBE_PATHS = [
        'path.env'       => '/(^|\/)\.env(\.\w+)?$/i',
        'path.git'       => '/(^|\/)\.(git|svn|hg)(\/|$)/i',
        'path.aws'       => '/(^|\/)\.aws\/credentials$/i',
        'path.secret'    => '/(^|\/)(\.ssh(\/|$)|\.htpasswd$|\.npmrc$|\.pgpass$|\.bash_history$|\.git-credentials$|id_(rsa|ed25519|ecdsa)$|\.docker\/config\.json$)/i',
        'path.wordpress' => '/(^|\/)(wp-admin|wp-login\.php|xmlrpc\.php|wp-content\/plugins)/i',
        'path.dbadmin'   => '/(^|\/)(phpmyadmin|pma|myadmin|adminer(\.php)?)(\/|$)/i',
        'path.phpunit'   => '/vendor\/phpunit\//i',
        'path.backup'    => '/\.(bak|old|orig|swp|sql|sql\.gz|tar\.gz|zip)$/i',
        'path.actuator'  => '/(^|\/)(actuator|server-status|server-info|_profiler|telescope)(\/|$)/i',
        'path.config'    => '/(^|\/)(config\.php|web\.config|composer\.(json|lock)|docker-compose\.ya?ml|\.htaccess|\.DS_Store)$/i',
        'path.debug'     => '/(^|\/)(_ignition\/|_debugbar\/|phpinfo\.php$|info\.php$|debug\/default\/view)/i',
        'path.shell'     => '/(^|\/)(shell|cmd|c99|r57|webshell)\.php$/i',
        'path.cgi'       => '/(^|\/)cgi-bin\//i',
    ];

    /** Probe yang tidak pernah sah walau aplikasi punya rute serupa. */
    public const ALWAYS_PROBE = ['path.env', 'path.git', 'path.aws', 'path.secret'];

    /** keluarga user-agent pemindai otomatis */
    public const AGENTS = [
        'qaify'       => '/qaify(scanner|monitor)/i',
        'sqlmap'      => '/sqlmap/i',
        'nikto'       => '/nikto/i',
        'nuclei'      => '/nuclei/i',
        'zgrab'       => '/zgrab/i',
        'masscan'     => '/masscan/i',
        'nmap'        => '/nmap/i',
        'gobuster'    => '/gobuster/i',
        'dirbuster'   => '/dirbuster/i',
        'dirsearch'   => '/dirsearch/i',
        'feroxbuster' => '/feroxbuster/i',
        'ffuf'        => '/fuzz faster|ffuf/i',
        'wfuzz'       => '/wfuzz/i',
        'wpscan'      => '/wpscan/i',
        'whatweb'     => '/whatweb/i',
        'acunetix'    => '/acunetix|wvs/i',
        'netsparker'  => '/netsparker|invicti/i',
        'nessus'      => '/nessus/i',
        'openvas'     => '/openvas/i',
        'arachni'     => '/arachni/i',
        'skipfish'    => '/skipfish/i',
        'commix'      => '/commix/i',
        'xsstrike'    => '/xsstrike/i',
        'jaeles'      => '/jaeles/i',
        'zmeu'        => '/zmeu/i',
        'hydra'       => '/hydra/i',
        'zap'         => '/owasp[ _-]?zap|zaproxy/i',
    ];

    /**
     * @param string $path path tanpa query, boleh diawali "/"
     * @param string $query query string mentah (hanya dicocokkan, tidak pernah dikirim)
     * @param RequestParts|null $parts bagian request yang sudah diekstrak (body & header ikut diperiksa); null = path+query
     * @param bool|null $loginFailed hasil penilaian login gagal dari Observe (422/redirect berisi error); null = dari status
     */
    public function classify(string $method, string $path, string $query, int $status, ?string $userAgent, bool $isLogin, bool $statusEvents = true, ?RequestParts $parts = null, ?bool $loginFailed = null): ?Detection
    {
        $agent = self::agent($userAgent);

        $failed = $loginFailed ?? ($isLogin && $method === 'POST' && in_array($status, [401, 403, 429], true));
        if ($failed) {
            return new Detection('auth_failed', $status === 429 ? 'login.locked' : 'login', $status === 429 ? 'medium' : 'low', $agent);
        }

        if (($rule = ($parts ?? RequestParts::fromStrings($path, $query))->payloadRule()) !== null) {
            // dijawab sukses: payload mungkin sampai ke logika aplikasi
            return new Detection('payload', $rule, $status < 400 ? 'high' : self::PAYLOADS[$rule][1], $agent);
        }

        if (($rule = self::probeRule($path)) !== null) {
            // berkas sensitif benar-benar tersaji = terekspos
            return new Detection('probe_path', $rule, $status >= 200 && $status < 300 ? 'high' : 'low', $agent);
        }

        if ($agent !== null) {
            return new Detection('scanner', "ua.{$agent}", 'medium', $agent);
        }

        if (! $statusEvents) {
            return null;
        }

        return match (true) {
            $status >= 500 => new Detection('server_error', "http.{$status}", 'low', null),
            $status === 401 => new Detection('unauthorized', 'http.401', 'low', null),
            $status === 403 => new Detection('forbidden', 'http.403', 'low', null),
            $status === 429 => new Detection('rate_limited', 'http.429', 'low', null),
            default => null,
        };
    }

    /** Aturan payload pertama yang cocok pada path+query, atau null. */
    public static function payloadRule(string $path, string $query = ''): ?string
    {
        return RequestParts::fromStrings($path, $query)->payloadRule();
    }

    /** Aturan payload pertama yang cocok pada bagian request mana pun (header hanya Log4Shell), atau null. */
    public static function matchParts(RequestParts $parts): ?string
    {
        $log4shell = self::PAYLOADS['log4shell'][0];
        foreach ($parts->headers as $header) {
            if (preg_match($log4shell, self::normalize($header)) === 1) {
                return 'log4shell';
            }
        }

        $values = array_map(self::normalize(...), $parts->values);
        $body = array_map(self::normalize(...), $parts->body);
        foreach (self::PAYLOADS as $rule => [$regex]) {
            foreach ($values as $haystack) {
                if (preg_match($regex, $haystack) === 1) {
                    return $rule;
                }
            }
            $bodyRegex = self::BODY_RULES[$rule] ?? $regex;
            foreach ($body as $haystack) {
                if (preg_match($bodyRegex, $haystack) === 1) {
                    return $rule;
                }
            }
        }

        return null;
    }

    /** Aturan probe berkas sensitif pertama yang cocok pada path, atau null. */
    public static function probeRule(string $path): ?string
    {
        $cleanPath = ltrim(self::decode($path), '/');
        foreach (self::PROBE_PATHS as $rule => $regex) {
            if (preg_match($regex, $cleanPath) === 1) {
                return $rule;
            }
        }

        return null;
    }

    public static function agent(?string $userAgent): ?string
    {
        if (! $userAgent) {
            return null;
        }
        foreach (self::AGENTS as $family => $regex) {
            if (preg_match($regex, $userAgent) === 1) {
                return $family;
            }
        }

        return null;
    }

    /**
     * Bentuk kanonik sebelum regex: decode URL berulang (payload sering di-encode ganda), entitas HTML, NUL dibuang,
     * NBSP → spasi, komentar SQL dibuang (versi MySQL `/*!50000SELECT*\/` dibuka isinya), dan lookup Log4Shell
     * bersarang (`${lower:j}`, `${::-j}`) diurai.
     */
    public static function normalize(string $value): string
    {
        $value = self::decode($value);
        if (str_contains($value, '&')) {
            $value = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }
        $value = str_replace(["\0", "\xC2\xA0", "\x0B", "\x0C"], ['', ' ', ' ', ' '], $value);
        if (! mb_check_encoding($value, 'UTF-8')) {
            // byte lepas (mis. %a0 dipakai sebagai spasi di MySQL)
            $value = (string) preg_replace('/[\x80-\xFF]/', ' ', $value);
        }
        if (str_contains($value, '/*')) {
            $value = (string) preg_replace('/\/\*!\d*(.*?)\*\//s', ' $1 ', $value);
            $value = (string) preg_replace('/\/\*.*?\*\//s', ' ', $value);
        }
        if (str_contains($value, '${')) {
            for ($i = 0; $i < 5; $i++) {
                $next = (string) preg_replace(['/\$\{(?:lower|upper):([^{}$]*)\}/i', '/\$\{[^{}$]*?:-([^{}$]*)\}/'], '$1', $value);
                if ($next === $value) {
                    break;
                }
                $value = $next;
            }
        }

        return $value;
    }

    /** URL-decode berulang, dibatasi 3 putaran. */
    private static function decode(string $value): string
    {
        for ($i = 0; $i < 3; $i++) {
            $next = rawurldecode(str_replace('+', ' ', $value));
            if ($next === $value) {
                break;
            }
            $value = $next;
        }

        return $value;
    }
}
