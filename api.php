<?php
declare(strict_types=1);
require __DIR__ . '/inc.php';

header('X-Content-Type-Options: nosniff');

$action = (string)($_GET['action'] ?? '');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$post = $method === 'POST';

// Protección CSRF: las peticiones que escriben deben llevar esta cabecera propia.
if ($post && ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') !== 'calendario') {
    fail(403, 'Petición no válida');
}

$body = [];
if ($post) {
    $raw = file_get_contents('php://input');
    if ($raw !== '' && $raw !== false) {
        $body = json_decode($raw, true);
        if (!is_array($body)) fail(400, 'JSON no válido');
    }
}

function require_user(): array {
    $u = current_user();
    if (!$u) fail(401, 'Sesión no iniciada');
    return $u;
}
function require_admin(): array {
    $u = require_user();
    if ($u['role'] !== 'admin') fail(403, 'Solo administradores');
    return $u;
}
function can_edit(array $u): bool {
    return in_array($u['role'], ['admin', 'editor'], true);
}
function clean_letter($v): ?string {
    if ($v === null || $v === '') return null;
    if (is_string($v) && in_array($v, ['M', 'T', 'N'], true)) return $v;
    throw new InvalidArgumentException('Turno no válido');
}
function clean_date($d): string {
    if (!is_string($d) || !preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $d, $m)
        || !checkdate((int)$m[2], (int)$m[3], (int)$m[1])
        || (int)$m[1] < 2000 || (int)$m[1] > 2100) {
        throw new InvalidArgumentException('Fecha no válida');
    }
    return $d;
}
function admin_count(): int {
    return (int)db()->query("SELECT COUNT(*) FROM users WHERE role = 'admin'")->fetchColumn();
}
function min_pass(string $p): void {
    if (strlen($p) < 8) fail(400, 'La contraseña debe tener al menos 8 caracteres');
}

try {
    $pdo = null;
    switch ($action) {

        case 'login': {
            if (!$post) fail(405, 'Método no permitido');
            $pdo = db();
            start_session();
            $ip = substr((string)($_SERVER['REMOTE_ADDR'] ?? ''), 0, 45);
            $pdo->prepare('DELETE FROM login_attempts WHERE ts < ?')->execute([time() - 900]);
            $st = $pdo->prepare('SELECT COUNT(*) FROM login_attempts WHERE ip = ?');
            $st->execute([$ip]);
            if ((int)$st->fetchColumn() >= 10) fail(429, 'Demasiados intentos. Espera unos minutos.');

            $email = strtolower(trim((string)($body['email'] ?? '')));
            $pass = (string)($body['password'] ?? '');
            $st = $pdo->prepare('SELECT id, email, name, role, pass_hash FROM users WHERE email = ?');
            $st->execute([$email]);
            $u = $st->fetch();
            $ok = $u ? password_verify($pass, $u['pass_hash']) : (password_verify($pass, password_hash('x', PASSWORD_DEFAULT)) && false);
            if (!$ok) {
                $pdo->prepare('INSERT INTO login_attempts (ip, ts) VALUES (?, ?)')->execute([$ip, time()]);
                usleep(300000);
                fail(401, 'Email o contraseña incorrectos');
            }
            $pdo->prepare('DELETE FROM login_attempts WHERE ip = ?')->execute([$ip]);
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)$u['id'];
            $_SESSION['last'] = time();
            out(['user' => ['id' => (int)$u['id'], 'email' => $u['email'], 'name' => $u['name'], 'role' => $u['role']]]);
        }

        case 'logout': {
            if (!$post) fail(405, 'Método no permitido');
            start_session();
            $_SESSION = [];
            session_destroy();
            out(['ok' => true]);
        }

        case 'me': {
            out(['user' => require_user()]);
        }

        case 'data': {
            $u = require_user();
            $y = (int)($_GET['year'] ?? gmdate('Y'));
            if ($y < 2000 || $y > 2100) fail(400, 'Año no válido');
            $span = max(1, min(8, (int)($_GET['span'] ?? 1)));
            $from = ($y - 1) . '-12-15';
            $to = ($y + $span) . '-01-15';
            $pdo = db();
            $days = [];
            $st = $pdo->prepare('SELECT dt, p, k, v, l, h, s, r, n FROM days WHERE dt BETWEEN ? AND ?');
            $st->execute([$from, $to]);
            foreach ($st->fetchAll() as $r) {
                $o = [];
                if ($r['p']) $o['p'] = $r['p'];
                foreach (['k', 'v', 'l', 'h', 's', 'r'] as $f) if ((int)$r[$f]) $o[$f] = true;
                if ($r['n'] !== null && $r['n'] !== '') $o['n'] = $r['n'];
                if ($o) $days[substr((string)$r['dt'], 0, 10)] = $o;
            }
            $weeks = [];
            $st = $pdo->prepare('SELECT wk, o FROM weeks WHERE wk BETWEEN ? AND ?');
            $st->execute([$from, $to]);
            foreach ($st->fetchAll() as $r) $weeks[substr((string)$r['wk'], 0, 10)] = $r['o'];
            out(['from' => $from, 'to' => $to, 'days' => (object)$days, 'weeks' => (object)$weeks, 'user' => $u]);
        }

        case 'save': {
            if (!$post) fail(405, 'Método no permitido');
            $u = require_user();
            if (!can_edit($u)) fail(403, 'Tu usuario es de solo lectura');
            $days = $body['days'] ?? [];
            $weeks = $body['weeks'] ?? [];
            if (!is_array($days) || !is_array($weeks) || count($days) + count($weeks) > 1500) {
                fail(400, 'Datos no válidos');
            }
            $pdo = db();
            $pdo->beginTransaction();
            try {
                $ts = now_str();
                $delD = $pdo->prepare('DELETE FROM days WHERE dt = ?');
                $putD = $pdo->prepare('REPLACE INTO days (dt, p, k, v, l, h, s, r, n, upd_by, upd_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)');
                foreach ($days as $dt => $o) {
                    $dt = clean_date((string)$dt);
                    if (!is_array($o)) { $delD->execute([$dt]); continue; }
                    $p = clean_letter($o['p'] ?? null);
                    $f = [];
                    foreach (['k', 'v', 'l', 'h', 's', 'r'] as $k) $f[$k] = !empty($o[$k]) ? 1 : 0;
                    $n = isset($o['n']) ? trim((string)$o['n']) : '';
                    if (mb_strlen($n) > 500) $n = mb_substr($n, 0, 500);
                    if ($p === null && !array_sum($f) && $n === '') { $delD->execute([$dt]); continue; }
                    $putD->execute([$dt, $p, $f['k'], $f['v'], $f['l'], $f['h'], $f['s'], $f['r'], $n === '' ? null : $n, $u['id'], $ts]);
                }
                $delW = $pdo->prepare('DELETE FROM weeks WHERE wk = ?');
                $putW = $pdo->prepare('REPLACE INTO weeks (wk, o, upd_by, upd_at) VALUES (?,?,?,?)');
                foreach ($weeks as $wk => $l) {
                    $wk = clean_date((string)$wk);
                    $l = clean_letter($l);
                    if ($l === null) $delW->execute([$wk]);
                    else $putW->execute([$wk, $l, $u['id'], $ts]);
                }
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                throw $e;
            }
            out(['ok' => true]);
        }

        case 'change_password': {
            if (!$post) fail(405, 'Método no permitido');
            $u = require_user();
            $cur = (string)($body['current'] ?? '');
            $new = (string)($body['new'] ?? '');
            min_pass($new);
            $pdo = db();
            $st = $pdo->prepare('SELECT pass_hash FROM users WHERE id = ?');
            $st->execute([$u['id']]);
            $h = $st->fetchColumn();
            if (!$h || !password_verify($cur, (string)$h)) fail(400, 'La contraseña actual no es correcta');
            $pdo->prepare('UPDATE users SET pass_hash = ? WHERE id = ?')->execute([password_hash($new, PASSWORD_DEFAULT), $u['id']]);
            out(['ok' => true]);
        }

        case 'users': {
            require_admin();
            $rows = db()->query('SELECT id, email, name, role FROM users ORDER BY name')->fetchAll();
            foreach ($rows as &$r) $r['id'] = (int)$r['id'];
            out(['users' => $rows]);
        }

        case 'user_save': {
            if (!$post) fail(405, 'Método no permitido');
            require_admin();
            $pdo = db();
            $id = (int)($body['id'] ?? 0);
            $email = strtolower(trim((string)($body['email'] ?? '')));
            $name = trim((string)($body['name'] ?? ''));
            $role = (string)($body['role'] ?? 'viewer');
            $pass = (string)($body['password'] ?? '');
            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 190) fail(400, 'Email no válido');
            if ($name === '' || mb_strlen($name) > 60) fail(400, 'El nombre es obligatorio (máx. 60 caracteres)');
            if (!in_array($role, ROLES, true)) fail(400, 'Rol no válido');
            if ($id === 0 || $pass !== '') min_pass($pass);

            $st = $pdo->prepare('SELECT id FROM users WHERE email = ? AND id <> ?');
            $st->execute([$email, $id]);
            if ($st->fetch()) fail(409, 'Ya existe un usuario con ese email');

            if ($id) {
                $st = $pdo->prepare('SELECT role FROM users WHERE id = ?');
                $st->execute([$id]);
                $cur = $st->fetch();
                if (!$cur) fail(404, 'Usuario no encontrado');
                if ($cur['role'] === 'admin' && $role !== 'admin' && admin_count() <= 1) {
                    fail(400, 'Debe quedar al menos un administrador');
                }
                if ($pass !== '') {
                    $pdo->prepare('UPDATE users SET email = ?, name = ?, role = ?, pass_hash = ? WHERE id = ?')
                        ->execute([$email, $name, $role, password_hash($pass, PASSWORD_DEFAULT), $id]);
                } else {
                    $pdo->prepare('UPDATE users SET email = ?, name = ?, role = ? WHERE id = ?')
                        ->execute([$email, $name, $role, $id]);
                }
            } else {
                $pdo->prepare('INSERT INTO users (email, name, pass_hash, role, created_at) VALUES (?,?,?,?,?)')
                    ->execute([$email, $name, password_hash($pass, PASSWORD_DEFAULT), $role, now_str()]);
            }
            out(['ok' => true]);
        }

        case 'user_delete': {
            if (!$post) fail(405, 'Método no permitido');
            $me = require_admin();
            $id = (int)($body['id'] ?? 0);
            if ($id === $me['id']) fail(400, 'No puedes eliminar tu propio usuario');
            $pdo = db();
            $st = $pdo->prepare('SELECT role FROM users WHERE id = ?');
            $st->execute([$id]);
            $cur = $st->fetch();
            if (!$cur) fail(404, 'Usuario no encontrado');
            if ($cur['role'] === 'admin' && admin_count() <= 1) fail(400, 'Debe quedar al menos un administrador');
            $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
            out(['ok' => true]);
        }

        default:
            fail(404, 'Acción no encontrada');
    }
} catch (InvalidArgumentException $e) {
    fail(400, $e->getMessage());
} catch (PDOException $e) {
    error_log('calendario: ' . $e->getMessage());
    fail(500, 'Error de base de datos. ¿Has ejecutado install.php?');
}
