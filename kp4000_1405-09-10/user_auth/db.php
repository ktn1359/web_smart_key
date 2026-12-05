<?php
declare(strict_types=1);
function auth_db(): PDO {
 static $pdo=null; if ($pdo instanceof PDO) return $pdo;
 $path=__DIR__.'/../kp4000/private_data/kp4000.sqlite';
 if (!extension_loaded('pdo_sqlite')) throw new RuntimeException('PDO_SQLITE extension is not installed');
 if (!is_file($path) || !is_readable($path)) throw new RuntimeException('SQLite file missing or unreadable: '.$path);
 $pdo=new PDO('sqlite:'.$path,null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
 $pdo->exec('PRAGMA busy_timeout=5000');
 $pdo->exec("CREATE TABLE IF NOT EXISTS auth_users (id INTEGER PRIMARY KEY AUTOINCREMENT, phone TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL)");
 return $pdo;
}
