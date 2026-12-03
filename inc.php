<?php
declare(strict_types=1);
require __DIR__ . '/config.php';

const ROLES = ['admin', 'editor', 'viewer'];

function out($data, int $code = 200): never {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function fail(int $code, string $msg): never {
    out(['error' => $msg], $code);
}

function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    if (DB_PASS === 'PON_AQUI_LA_CONTRASENA') {
        fail(500, 'Falta configurar la contraseña de la base de datos en config.php');
    }
    $custom = defined('DB_DSN');
    $dsn = $custom ? DB_DSN : 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4';
    $pdo = new PDO($dsn, $custom ? null : DB_USER, $custom ? null : DB_PASS, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    migrate($pdo);
    return $pdo;
}

// Añade columnas nuevas a bases de datos ya creadas (se ejecuta solo si faltan)
function migrate(PDO $pdo): void {
    $drv = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
    if ($drv === 'sqlite') {
        $has = false;
        foreach ($pdo->query('PRAGMA table_info(days)')->fetchAll() as $c) if ($c['name'] === 'r') $has = true;
        if (!$has && $pdo->query("SELECT name FROM sqlite_master WHERE name='days'")->fetch()) {
            $pdo->exec('ALTER TABLE days ADD COLUMN r INTEGER NOT NULL DEFAULT 0');
        }
    } else {
        $st = $pdo->query("SHOW COLUMNS FROM days LIKE 'r'");
        if ($st && !$st->fetch()) $pdo->exec('ALTER TABLE days ADD COLUMN r TINYINT(1) NOT NULL DEFAULT 0 AFTER s');
    }
}

function start_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    $life = 60 * 60 * 24 * 7; // la sesión caduca tras 7 días sin usar la app
    ini_set('session.gc_maxlifetime', (string)$life);
    // Carpeta propia para las sesiones: así otras webs del mismo hosting
    // (con una caducidad más corta) no las borran antes de tiempo.
    $sdir = dirname(__DIR__) . '/sessions-calendario';
    if (!is_dir($sdir)) @mkdir($sdir, 0700, true);
    if (is_dir($sdir) && is_writable($sdir)) {
        ini_set('session.save_path', $sdir);
        ini_set('session.gc_probability', '1');
        ini_set('session.gc_divisor', '100');
    }
    session_name('calsid');
    session_set_cookie_params([
        'lifetime' => $life,
        'path' => '/',
        'secure' => $https,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
    $now = time();
    if (!empty($_SESSION['last']) && $now - (int)$_SESSION['last'] > $life) {
        $_SESSION = [];
    }
    if (!empty($_SESSION['uid'])) {
        $_SESSION['last'] = $now;
        // Renueva la cookie: la caducidad cuenta desde el último uso
        setcookie(session_name(), session_id(), [
            'expires' => $now + $life, 'path' => '/', 'secure' => $https,
            'httponly' => true, 'samesite' => 'Lax',
        ]);
    }
}

function current_user(): ?array {
    start_session();
    if (empty($_SESSION['uid'])) return null;
    $st = db()->prepare('SELECT id, email, name, role FROM users WHERE id = ?');
    $st->execute([(int)$_SESSION['uid']]);
    $u = $st->fetch();
    if (!$u) {
        $_SESSION = [];
        return null;
    }
    $u['id'] = (int)$u['id'];
    return $u;
}

function now_str(): string {
    return gmdate('Y-m-d H:i:s');
}

function create_schema(PDO $pdo): void {
    $drv = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
    if ($drv === 'sqlite') {
        $sql = [
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, pass_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'viewer', created_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS days (dt TEXT PRIMARY KEY, p TEXT NULL, k INTEGER NOT NULL DEFAULT 0, v INTEGER NOT NULL DEFAULT 0, l INTEGER NOT NULL DEFAULT 0, h INTEGER NOT NULL DEFAULT 0, s INTEGER NOT NULL DEFAULT 0, r INTEGER NOT NULL DEFAULT 0, n TEXT NULL, upd_by INTEGER NULL, upd_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS weeks (wk TEXT PRIMARY KEY, o TEXT NOT NULL, upd_by INTEGER NULL, upd_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT NOT NULL, ts INTEGER NOT NULL)",
        ];
    } else {
        $t = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
        $sql = [
            "CREATE TABLE IF NOT EXISTS users (id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, email VARCHAR(190) NOT NULL UNIQUE, name VARCHAR(60) NOT NULL, pass_hash VARCHAR(255) NOT NULL, role VARCHAR(10) NOT NULL DEFAULT 'viewer', created_at DATETIME NOT NULL) $t",
            "CREATE TABLE IF NOT EXISTS days (dt DATE NOT NULL PRIMARY KEY, p CHAR(1) NULL, k TINYINT(1) NOT NULL DEFAULT 0, v TINYINT(1) NOT NULL DEFAULT 0, l TINYINT(1) NOT NULL DEFAULT 0, h TINYINT(1) NOT NULL DEFAULT 0, s TINYINT(1) NOT NULL DEFAULT 0, r TINYINT(1) NOT NULL DEFAULT 0, n VARCHAR(500) NULL, upd_by INT UNSIGNED NULL, upd_at DATETIME NOT NULL) $t",
            "CREATE TABLE IF NOT EXISTS weeks (wk DATE NOT NULL PRIMARY KEY, o CHAR(1) NOT NULL, upd_by INT UNSIGNED NULL, upd_at DATETIME NOT NULL) $t",
            "CREATE TABLE IF NOT EXISTS login_attempts (ip VARCHAR(45) NOT NULL, ts INT UNSIGNED NOT NULL, KEY idx_ip (ip)) $t",
        ];
    }
    foreach ($sql as $q) $pdo->exec($q);
}
