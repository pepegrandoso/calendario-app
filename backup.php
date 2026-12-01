<?php
// Copia de seguridad diaria (solo se ejecuta desde cron, nunca desde el navegador).
// Guarda un .sql.gz en ~/backups-calendario y conserva las últimas 30.
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/inc.php';

$dir = dirname(__DIR__) . '/backups-calendario';
if (!is_dir($dir) && !mkdir($dir, 0700, true)) { fwrite(STDERR, "No se pudo crear $dir\n"); exit(1); }

$pdo = db();
$sql = "-- Copia calendario " . gmdate('Y-m-d H:i:s') . " UTC\nSET NAMES utf8mb4;\n";
foreach (['users', 'days', 'weeks'] as $t) {
    $sql .= "DELETE FROM `$t`;\n";
    foreach ($pdo->query("SELECT * FROM `$t`")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $cols = '`' . implode('`,`', array_keys($r)) . '`';
        $vals = implode(',', array_map(fn($v) => $v === null ? 'NULL' : $pdo->quote((string)$v), $r));
        $sql .= "INSERT INTO `$t` ($cols) VALUES ($vals);\n";
    }
}
$file = $dir . '/calendario-' . date('Y-m-d_H-i') . '.sql.gz';
file_put_contents($file, gzencode($sql, 9));
$all = glob($dir . '/calendario-*.sql.gz'); sort($all);
foreach (array_slice($all, 0, max(0, count($all) - 30)) as $old) @unlink($old);
echo "OK " . basename($file) . "\n";
