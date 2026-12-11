<?php
/**
 * KP4000 schema migration v1 -> v2
 * Manual, one-time, administrator-only migration.
 * This file does NOT use app_db(); it connects directly to DB_FILE.
 */

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/admin_auth.php';
admin_require_login();

header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
echo '<!doctype html><html lang="en"><meta charset="utf-8"><title>KP4000 Migration v2</title><body><pre>'; 

function m2_out($message)
{
    echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . "\n";
}

function m2_identifiers(PDO $db, $table)
{
    $stmt = $db->query('PRAGMA table_info(' . $table . ')');
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $names = array();
    foreach ($rows as $row) {
        $names[] = $row['name'];
    }
    return $names;
}

function m2_table_exists(PDO $db, $table)
{
    $stmt = $db->prepare("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?");
    $stmt->execute(array($table));
    return (int)$stmt->fetchColumn() > 0;
}

function m2_quote_sql_string($value)
{
    return "'" . str_replace("'", "''", $value) . "'";
}

function m2_integrity(PDO $db)
{
    $rows = $db->query('PRAGMA integrity_check')->fetchAll(PDO::FETCH_COLUMN);
    return count($rows) === 1 && $rows[0] === 'ok';
}

function m2_foreign_keys_ok(PDO $db)
{
    return count($db->query('PRAGMA foreign_key_check')->fetchAll(PDO::FETCH_ASSOC)) === 0;
}

function m2_create_backup(PDO $source)
{
    $home = realpath(dirname(dirname(APP_ROOT)));
    if ($home === false || !is_dir($home) || !is_writable($home)) {
        throw new RuntimeException('HOME_BACKUP_LOCATION_NOT_WRITABLE');
    }

    $backupDir = $home . DIRECTORY_SEPARATOR . 'kp4000_backups';
    if (!is_dir($backupDir)) {
        if (!mkdir($backupDir, 0700, true) && !is_dir($backupDir)) {
            throw new RuntimeException('BACKUP_DIRECTORY_CREATE_FAILED');
        }
    }

    $realBackupDir = realpath($backupDir);
    $documentRoot = isset($_SERVER['DOCUMENT_ROOT']) ? realpath($_SERVER['DOCUMENT_ROOT']) : false;
    if ($realBackupDir === false || !is_writable($realBackupDir)) {
        throw new RuntimeException('BACKUP_DIRECTORY_NOT_WRITABLE');
    }
    if ($documentRoot !== false && strpos($realBackupDir . DIRECTORY_SEPARATOR, rtrim($documentRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR) === 0) {
        throw new RuntimeException('BACKUP_DIRECTORY_INSIDE_WEB_ROOT');
    }

    $backupFile = $realBackupDir . DIRECTORY_SEPARATOR . 'kp4000_pre_v2_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(3)) . '.sqlite';
    if (file_exists($backupFile)) {
        throw new RuntimeException('BACKUP_FILE_ALREADY_EXISTS');
    }

    $source->exec('PRAGMA busy_timeout = 15000');
    $source->exec('VACUUM INTO ' . m2_quote_sql_string($backupFile));

    if (!is_file($backupFile) || filesize($backupFile) <= 0) {
        throw new RuntimeException('BACKUP_FILE_MISSING_OR_EMPTY');
    }

    $backup = new PDO('sqlite:' . $backupFile, null, null, array(
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
    ));
    $backup->exec('PRAGMA query_only = ON');
    if (!m2_integrity($backup)) {
        throw new RuntimeException('BACKUP_INTEGRITY_CHECK_FAILED');
    }
    if ((int)$backup->query('PRAGMA user_version')->fetchColumn() !== 1) {
        throw new RuntimeException('BACKUP_SCHEMA_VERSION_MISMATCH');
    }

    return array($backupFile, $backup);
}

function m2_apply_schema(PDO $db)
{
    // Existing prototype tables are known to be empty; never drop populated tables.
    if ((int)$db->query('SELECT COUNT(*) FROM projects')->fetchColumn() !== 0 ||
        (int)$db->query('SELECT COUNT(*) FROM project_members')->fetchColumn() !== 0) {
        throw new RuntimeException('PROTOTYPE_PROJECT_TABLES_NOT_EMPTY');
    }

    $db->exec('DROP TABLE project_members');
    $db->exec('DROP TABLE projects');

    $db->exec("CREATE TABLE projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NULL,
        installer_user_id INTEGER NULL,
        name TEXT NOT NULL,
        project_type TEXT NOT NULL CHECK(project_type IN ('apartment','villa','office','shop','other')),
        address TEXT NULL,
        description TEXT NULL,
        status TEXT NOT NULL CHECK(status IN ('installing','pending_owner','active')),
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        ownership_transferred_at INTEGER NULL,
        FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE RESTRICT,
        FOREIGN KEY(installer_user_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        CHECK(status <> 'active' OR user_id IS NOT NULL),
        CHECK(status = 'active' OR user_id IS NULL)
    )");

    $db->exec("CREATE TABLE project_members (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        phone TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('active','pending','disabled')),
        can_manage_members INTEGER NOT NULL DEFAULT 0 CHECK(can_manage_members IN (0,1)),
        can_manage_devices INTEGER NOT NULL DEFAULT 0 CHECK(can_manage_devices IN (0,1)),
        can_manage_settings INTEGER NOT NULL DEFAULT 0 CHECK(can_manage_settings IN (0,1)),
        created_at INTEGER NOT NULL,
        UNIQUE(project_id,user_id),
        UNIQUE(project_id,id),
        FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
    )");

    $db->exec("CREATE TRIGGER project_members_phone_insert
        BEFORE INSERT ON project_members
        FOR EACH ROW
        WHEN NOT EXISTS (SELECT 1 FROM auth_users WHERE id=NEW.user_id AND phone=NEW.phone)
        BEGIN SELECT RAISE(ABORT,'PROJECT_MEMBER_PHONE_MISMATCH'); END");
    $db->exec("CREATE TRIGGER project_members_phone_update
        BEFORE UPDATE OF user_id,phone ON project_members
        FOR EACH ROW
        WHEN NOT EXISTS (SELECT 1 FROM auth_users WHERE id=NEW.user_id AND phone=NEW.phone)
        BEGIN SELECT RAISE(ABORT,'PROJECT_MEMBER_PHONE_MISMATCH'); END");
    $db->exec("CREATE TRIGGER auth_users_phone_sync
        AFTER UPDATE OF phone ON auth_users
        FOR EACH ROW
        BEGIN UPDATE project_members SET phone=NEW.phone WHERE user_id=NEW.id; END");

    $db->exec("CREATE TABLE project_invitations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        invitation_type TEXT NOT NULL CHECK(invitation_type IN ('initial_owner','ownership_transfer')),
        invited_phone TEXT NOT NULL,
        invited_user_id INTEGER NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_by INTEGER NULL,
        expires_at INTEGER NOT NULL,
        accepted_at INTEGER NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','expired','cancelled')),
        created_at INTEGER NOT NULL,
        FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
        FOREIGN KEY(invited_user_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(created_by) REFERENCES auth_users(id) ON DELETE SET NULL
    )");

    $db->exec("CREATE TABLE project_ownership_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        previous_owner_id INTEGER NULL,
        new_owner_id INTEGER NULL,
        invitation_id INTEGER NULL,
        transferred_at INTEGER NOT NULL,
        FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
        FOREIGN KEY(previous_owner_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(new_owner_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(invitation_id) REFERENCES project_invitations(id) ON DELETE SET NULL
    )");

    // Preserve all existing device columns and data; add only nullable/new fields.
    $db->exec('ALTER TABLE devices ADD COLUMN project_id INTEGER NULL REFERENCES projects(id) ON DELETE SET NULL');
    $db->exec('ALTER TABLE devices ADD COLUMN public_ip TEXT NULL');
    $db->exec("ALTER TABLE devices ADD COLUMN security_status TEXT NOT NULL DEFAULT 'normal' CHECK(security_status IN ('normal','reported_stolen','ownership_disputed','blocked'))");

    $db->exec('CREATE INDEX idx_devices_project_id ON devices(project_id)');
    $db->exec('CREATE INDEX idx_project_members_user_status ON project_members(user_id,status)');

    $db->exec("CREATE TABLE relay_access (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        device_mac TEXT NOT NULL COLLATE NOCASE,
        relay_index INTEGER NOT NULL CHECK(relay_index BETWEEN 0 AND 15),
        user_id INTEGER NOT NULL,
        can_view INTEGER NOT NULL DEFAULT 0 CHECK(can_view IN (0,1)),
        can_control INTEGER NOT NULL DEFAULT 0 CHECK(can_control IN (0,1)),
        UNIQUE(project_id,device_mac,relay_index,user_id),
        CHECK(can_control <= can_view),
        FOREIGN KEY(project_id,user_id) REFERENCES project_members(project_id,user_id) ON DELETE CASCADE,
        FOREIGN KEY(device_mac) REFERENCES devices(mac) ON DELETE CASCADE
    )");
    $db->exec("CREATE TRIGGER relay_access_validate_insert
        BEFORE INSERT ON relay_access
        FOR EACH ROW
        WHEN NOT EXISTS (SELECT 1 FROM devices WHERE mac=NEW.device_mac AND project_id=NEW.project_id)
          OR NOT EXISTS (SELECT 1 FROM project_members WHERE project_id=NEW.project_id AND user_id=NEW.user_id AND status='active')
        BEGIN SELECT RAISE(ABORT,'RELAY_ACCESS_PROJECT_OR_MEMBER_INVALID'); END");
    $db->exec("CREATE TRIGGER relay_access_validate_update
        BEFORE UPDATE OF project_id,device_mac,user_id ON relay_access
        FOR EACH ROW
        WHEN NOT EXISTS (SELECT 1 FROM devices WHERE mac=NEW.device_mac AND project_id=NEW.project_id)
          OR NOT EXISTS (SELECT 1 FROM project_members WHERE project_id=NEW.project_id AND user_id=NEW.user_id AND status='active')
        BEGIN SELECT RAISE(ABORT,'RELAY_ACCESS_PROJECT_OR_MEMBER_INVALID'); END");

    $db->exec("CREATE TABLE device_configs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        config_key TEXT NOT NULL,
        category TEXT NOT NULL,
        source TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        config_json TEXT NOT NULL,
        updated_by INTEGER NULL,
        updated_at INTEGER NOT NULL,
        UNIQUE(project_id,id),
        UNIQUE(project_id,config_key),
        FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
        FOREIGN KEY(updated_by) REFERENCES auth_users(id) ON DELETE SET NULL
    )");

    $db->exec("CREATE TABLE device_config_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        config_id INTEGER NOT NULL,
        version INTEGER NOT NULL,
        config_json TEXT NOT NULL,
        changed_by INTEGER NULL,
        created_at INTEGER NOT NULL,
        UNIQUE(config_id,version),
        FOREIGN KEY(config_id) REFERENCES device_configs(id) ON DELETE CASCADE,
        FOREIGN KEY(changed_by) REFERENCES auth_users(id) ON DELETE SET NULL
    )");

    $db->exec("CREATE TABLE device_config_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        config_id INTEGER NOT NULL,
        device_mac TEXT NOT NULL COLLATE NOCASE,
        created_at INTEGER NOT NULL,
        UNIQUE(project_id,config_id,device_mac),
        FOREIGN KEY(config_id) REFERENCES device_configs(id) ON DELETE CASCADE,
        FOREIGN KEY(device_mac) REFERENCES devices(mac) ON DELETE CASCADE
    )");
    $db->exec("CREATE TRIGGER device_config_devices_validate_insert
        BEFORE INSERT ON device_config_devices
        FOR EACH ROW
        WHEN NOT EXISTS (SELECT 1 FROM device_configs WHERE id=NEW.config_id AND project_id=NEW.project_id)
          OR NOT EXISTS (SELECT 1 FROM devices WHERE mac=NEW.device_mac AND project_id=NEW.project_id)
        BEGIN SELECT RAISE(ABORT,'CONFIG_DEVICE_PROJECT_MISMATCH'); END");
    $db->exec("CREATE TRIGGER device_config_devices_validate_update
        BEFORE UPDATE OF project_id,config_id,device_mac ON device_config_devices
        FOR EACH ROW
        WHEN NOT EXISTS (SELECT 1 FROM device_configs WHERE id=NEW.config_id AND project_id=NEW.project_id)
          OR NOT EXISTS (SELECT 1 FROM devices WHERE mac=NEW.device_mac AND project_id=NEW.project_id)
        BEGIN SELECT RAISE(ABORT,'CONFIG_DEVICE_PROJECT_MISMATCH'); END");


    // Transfer requests retain project/owner snapshots for audit purposes.
    $db->exec("CREATE TABLE device_transfer_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_mac TEXT NOT NULL COLLATE NOCASE,
        from_project_id INTEGER NOT NULL,
        from_project_name TEXT NOT NULL,
        from_owner_id INTEGER NULL,
        to_project_id INTEGER NOT NULL,
        to_project_name TEXT NOT NULL,
        to_owner_id INTEGER NULL,
        requested_by INTEGER NULL,
        source_approved_by INTEGER NULL,
        source_approved_at INTEGER NULL,
        destination_approved_by INTEGER NULL,
        destination_approved_at INTEGER NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','completed','rejected','cancelled','expired')),
        reason TEXT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        completed_at INTEGER NULL,
        FOREIGN KEY(device_mac) REFERENCES devices(mac) ON DELETE RESTRICT,
        FOREIGN KEY(from_owner_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(to_owner_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(requested_by) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(source_approved_by) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(destination_approved_by) REFERENCES auth_users(id) ON DELETE SET NULL,
        CHECK(from_project_id <> to_project_id)
    )");

    $db->exec("CREATE TABLE device_ownership_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_mac TEXT NOT NULL COLLATE NOCASE,
        event_type TEXT NOT NULL CHECK(event_type IN ('initial_assignment','transfer','project_release')),
        previous_project_id INTEGER NULL,
        previous_project_name TEXT NULL,
        previous_owner_id INTEGER NULL,
        new_project_id INTEGER NULL,
        new_project_name TEXT NULL,
        new_owner_id INTEGER NULL,
        transfer_request_id INTEGER NULL,
        changed_by INTEGER NULL,
        changed_at INTEGER NOT NULL,
        FOREIGN KEY(device_mac) REFERENCES devices(mac) ON DELETE RESTRICT,
        FOREIGN KEY(previous_owner_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(new_owner_id) REFERENCES auth_users(id) ON DELETE SET NULL,
        FOREIGN KEY(transfer_request_id) REFERENCES device_transfer_requests(id) ON DELETE SET NULL,
        FOREIGN KEY(changed_by) REFERENCES auth_users(id) ON DELETE SET NULL
    )");

    // Direct INSERT with an assigned project is forbidden. New devices are
    // inserted unassigned, then enrolled through the authenticated workflow.
    $db->exec("CREATE TRIGGER devices_insert_assignment_guard
        BEFORE INSERT ON devices
        FOR EACH ROW WHEN NEW.project_id IS NOT NULL
        BEGIN SELECT RAISE(ABORT,'DEVICE_MUST_BE_INSERTED_UNASSIGNED'); END");

    $db->exec("CREATE TRIGGER device_transfer_request_insert_guard
        BEFORE INSERT ON device_transfer_requests
        FOR EACH ROW WHEN NEW.status <> 'pending'
          OR NEW.source_approved_by IS NOT NULL OR NEW.source_approved_at IS NOT NULL
          OR NEW.destination_approved_by IS NOT NULL OR NEW.destination_approved_at IS NOT NULL
        BEGIN SELECT RAISE(ABORT,'DEVICE_TRANSFER_REQUEST_MUST_START_PENDING'); END");

    $db->exec("CREATE TRIGGER device_transfer_request_lock_guard
        BEFORE UPDATE OF device_mac,from_project_id,from_project_name,from_owner_id,
                         to_project_id,to_project_name,to_owner_id,requested_by,created_at,expires_at
        ON device_transfer_requests
        FOR EACH ROW WHEN OLD.source_approved_at IS NOT NULL
          OR OLD.destination_approved_at IS NOT NULL OR OLD.status <> 'pending'
        BEGIN SELECT RAISE(ABORT,'DEVICE_TRANSFER_REQUEST_LOCKED_AFTER_APPROVAL'); END");

    $db->exec("CREATE TRIGGER device_transfer_source_approval_guard
        BEFORE UPDATE OF source_approved_by,source_approved_at ON device_transfer_requests
        FOR EACH ROW WHEN NEW.source_approved_at IS NOT NULL AND (
          NEW.source_approved_by IS NULL OR NEW.source_approved_by IS NOT NEW.from_owner_id
          OR (EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.from_project_id)
              AND NOT EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.from_project_id AND p.user_id=NEW.from_owner_id))
          OR (NOT EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.from_project_id)
              AND NOT EXISTS(
                SELECT 1 FROM device_ownership_history h
                WHERE h.device_mac=NEW.device_mac AND h.event_type='project_release'
                  AND h.previous_project_id=NEW.from_project_id AND h.previous_owner_id=NEW.from_owner_id
                  AND h.id=(SELECT MAX(h2.id) FROM device_ownership_history h2 WHERE h2.device_mac=NEW.device_mac)
              ))
        ) BEGIN SELECT RAISE(ABORT,'DEVICE_TRANSFER_SOURCE_APPROVER_INVALID'); END");

    $db->exec("CREATE TRIGGER device_transfer_destination_approval_guard
        BEFORE UPDATE OF destination_approved_by,destination_approved_at ON device_transfer_requests
        FOR EACH ROW WHEN NEW.destination_approved_at IS NOT NULL AND (
          NEW.destination_approved_by IS NULL OR NEW.destination_approved_by IS NOT NEW.to_owner_id
          OR NOT EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.to_project_id AND p.user_id=NEW.to_owner_id)
        ) BEGIN SELECT RAISE(ABORT,'DEVICE_TRANSFER_DESTINATION_APPROVER_INVALID'); END");

    $db->exec("CREATE TRIGGER device_transfer_approve_guard
        BEFORE UPDATE OF status ON device_transfer_requests
        FOR EACH ROW WHEN NEW.status='approved' AND (
          NEW.expires_at < CAST(strftime('%s','now') AS INTEGER)
          OR NEW.source_approved_at IS NULL OR NEW.destination_approved_at IS NULL
          OR NEW.source_approved_by IS NOT NEW.from_owner_id
          OR NEW.destination_approved_by IS NOT NEW.to_owner_id
          OR (EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.from_project_id)
              AND NOT EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.from_project_id AND p.user_id=NEW.from_owner_id))
          OR (NOT EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.from_project_id)
              AND NOT EXISTS(
                SELECT 1 FROM device_ownership_history h
                WHERE h.device_mac=NEW.device_mac AND h.event_type='project_release'
                  AND h.previous_project_id=NEW.from_project_id AND h.previous_owner_id=NEW.from_owner_id
                  AND h.id=(SELECT MAX(h2.id) FROM device_ownership_history h2 WHERE h2.device_mac=NEW.device_mac)
              ))
          OR NOT EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.to_project_id AND p.user_id=NEW.to_owner_id)
        ) BEGIN SELECT RAISE(ABORT,'DEVICE_TRANSFER_APPROVALS_INVALID_OR_EXPIRED'); END");

    $db->exec("CREATE TRIGGER device_transfer_complete_guard
        BEFORE UPDATE OF status ON device_transfer_requests
        FOR EACH ROW WHEN NEW.status='completed'
          AND NOT EXISTS(SELECT 1 FROM devices d WHERE d.mac=NEW.device_mac AND d.project_id=NEW.to_project_id)
        BEGIN SELECT RAISE(ABORT,'DEVICE_TRANSFER_NOT_APPLIED'); END");

    $db->exec("CREATE TRIGGER devices_project_assignment_guard
        BEFORE UPDATE OF project_id ON devices
        FOR EACH ROW WHEN NEW.project_id IS NOT NULL AND OLD.project_id IS NOT NEW.project_id AND (
          NEW.security_status <> 'normal'
          OR (EXISTS(SELECT 1 FROM device_ownership_history WHERE device_mac=NEW.mac)
              AND NOT EXISTS(
                SELECT 1 FROM device_transfer_requests r
                WHERE r.device_mac=NEW.mac AND r.to_project_id=NEW.project_id
                  AND r.status='approved'
                  AND r.expires_at >= CAST(strftime('%s','now') AS INTEGER)
                  AND r.source_approved_at IS NOT NULL AND r.destination_approved_at IS NOT NULL
                  AND r.source_approved_by IS r.from_owner_id
                  AND r.destination_approved_by IS r.to_owner_id
                  AND r.from_project_id=CASE
                    WHEN OLD.project_id IS NOT NULL THEN OLD.project_id
                    ELSE (SELECT CASE WHEN h.event_type='project_release' THEN h.previous_project_id
                                      WHEN h.new_project_id IS NOT NULL THEN h.new_project_id
                                      ELSE h.previous_project_id END
                          FROM device_ownership_history h WHERE h.device_mac=NEW.mac ORDER BY h.id DESC LIMIT 1)
                  END
                  AND ((OLD.project_id IS NOT NULL AND EXISTS(
                         SELECT 1 FROM projects p WHERE p.id=OLD.project_id AND p.user_id=r.from_owner_id))
                    OR (OLD.project_id IS NULL AND NOT EXISTS(
                         SELECT 1 FROM projects p WHERE p.id=r.from_project_id) AND EXISTS(
                         SELECT 1 FROM device_ownership_history h WHERE h.device_mac=NEW.mac
                           AND h.event_type='project_release' AND h.previous_project_id=r.from_project_id
                           AND h.previous_owner_id=r.from_owner_id
                           AND h.id=(SELECT MAX(h2.id) FROM device_ownership_history h2 WHERE h2.device_mac=NEW.mac))))
                  AND EXISTS(SELECT 1 FROM projects p WHERE p.id=NEW.project_id AND p.user_id=r.to_owner_id)
              ))
        ) BEGIN SELECT RAISE(ABORT,'DEVICE_ASSIGNMENT_REQUIRES_VALID_APPROVED_TRANSFER'); END");

    $db->exec("CREATE TRIGGER devices_project_change_cleanup
        AFTER UPDATE OF project_id ON devices
        FOR EACH ROW
        WHEN OLD.project_id IS NOT NEW.project_id
        BEGIN
            DELETE FROM relay_access WHERE device_mac=NEW.mac AND project_id IS NOT NEW.project_id;
            DELETE FROM device_config_devices WHERE device_mac=NEW.mac AND project_id IS NOT NEW.project_id;
        END");

    $db->exec("CREATE TRIGGER devices_record_ownership_assignment
        AFTER UPDATE OF project_id ON devices
        FOR EACH ROW WHEN NEW.project_id IS NOT NULL AND OLD.project_id IS NOT NEW.project_id
        BEGIN
            INSERT INTO device_ownership_history (
                device_mac,event_type,previous_project_id,previous_project_name,previous_owner_id,
                new_project_id,new_project_name,new_owner_id,transfer_request_id,changed_at
            )
            SELECT NEW.mac,
                CASE WHEN EXISTS(SELECT 1 FROM device_ownership_history h WHERE h.device_mac=NEW.mac)
                     THEN 'transfer' ELSE 'initial_assignment' END,
                CASE WHEN OLD.project_id IS NOT NULL THEN OLD.project_id ELSE
                    (SELECT CASE WHEN h.event_type='project_release' THEN h.previous_project_id
                                 WHEN h.new_project_id IS NOT NULL THEN h.new_project_id
                                 ELSE h.previous_project_id END
                     FROM device_ownership_history h WHERE h.device_mac=NEW.mac ORDER BY h.id DESC LIMIT 1) END,
                CASE WHEN OLD.project_id IS NOT NULL THEN
                    (SELECT p.name FROM projects p WHERE p.id=OLD.project_id) ELSE
                    (SELECT COALESCE(h.previous_project_name,h.new_project_name) FROM device_ownership_history h
                     WHERE h.device_mac=NEW.mac ORDER BY h.id DESC LIMIT 1) END,
                CASE WHEN OLD.project_id IS NOT NULL THEN
                    (SELECT p.user_id FROM projects p WHERE p.id=OLD.project_id) ELSE
                    (SELECT COALESCE(h.previous_owner_id,h.new_owner_id) FROM device_ownership_history h
                     WHERE h.device_mac=NEW.mac ORDER BY h.id DESC LIMIT 1) END,
                NEW.project_id,(SELECT p.name FROM projects p WHERE p.id=NEW.project_id),
                (SELECT p.user_id FROM projects p WHERE p.id=NEW.project_id),
                (SELECT r.id FROM device_transfer_requests r
                 WHERE r.device_mac=NEW.mac AND r.to_project_id=NEW.project_id AND r.status='approved'
                   AND r.expires_at >= CAST(strftime('%s','now') AS INTEGER)
                   AND r.source_approved_by IS r.from_owner_id AND r.destination_approved_by IS r.to_owner_id
                   AND r.source_approved_at IS NOT NULL AND r.destination_approved_at IS NOT NULL
                 ORDER BY r.id DESC LIMIT 1),
                CAST(strftime('%s','now') AS INTEGER);
            UPDATE device_transfer_requests
            SET status='completed',completed_at=CAST(strftime('%s','now') AS INTEGER)
            WHERE id=(SELECT r.id FROM device_transfer_requests r
                      WHERE r.device_mac=NEW.mac AND r.to_project_id=NEW.project_id AND r.status='approved'
                        AND r.expires_at >= CAST(strftime('%s','now') AS INTEGER)
                        AND r.source_approved_by IS r.from_owner_id AND r.destination_approved_by IS r.to_owner_id
                        AND r.source_approved_at IS NOT NULL AND r.destination_approved_at IS NOT NULL
                      ORDER BY r.id DESC LIMIT 1);
        END");

    $db->exec("CREATE TRIGGER devices_record_ownership_release
        AFTER UPDATE OF project_id ON devices
        FOR EACH ROW
        WHEN OLD.project_id IS NOT NULL AND NEW.project_id IS NULL
        BEGIN
            INSERT INTO device_ownership_history (
                device_mac,event_type,previous_project_id,previous_project_name,previous_owner_id,
                new_project_id,new_project_name,changed_at
            )
            SELECT NEW.mac,'project_release',OLD.project_id,
                   COALESCE((SELECT p.name FROM projects p WHERE p.id=OLD.project_id),
                            (SELECT h.new_project_name FROM device_ownership_history h WHERE h.device_mac=NEW.mac ORDER BY h.id DESC LIMIT 1)),
                   COALESCE((SELECT p.user_id FROM projects p WHERE p.id=OLD.project_id),
                            (SELECT h.new_owner_id FROM device_ownership_history h WHERE h.device_mac=NEW.mac ORDER BY h.id DESC LIMIT 1)),
                   NULL,NULL,CAST(strftime('%s','now') AS INTEGER);
        END");

    $db->exec('CREATE INDEX idx_device_transfer_mac_status ON device_transfer_requests(device_mac,status)');
    $db->exec("CREATE UNIQUE INDEX idx_one_pending_device_transfer ON device_transfer_requests(device_mac) WHERE status='pending'");
    $db->exec('CREATE INDEX idx_device_ownership_mac_time ON device_ownership_history(device_mac,changed_at DESC)');
    $db->exec('CREATE INDEX idx_device_configs_project ON device_configs(project_id)');
    $db->exec('CREATE INDEX idx_config_history_config_version ON device_config_history(config_id,version DESC)');

    // This migration changes schema only. No project/device ownership is assigned here.
}

try {
    if (!extension_loaded('pdo_sqlite')) {
        throw new RuntimeException('PDO_SQLITE_MISSING');
    }
    if (!is_file(DB_FILE) || !is_readable(DB_FILE) || !is_writable(DB_FILE)) {
        throw new RuntimeException('DATABASE_FILE_NOT_READY');
    }
    if (!is_writable(DB_DIRECTORY)) {
        throw new RuntimeException('DATABASE_DIRECTORY_NOT_WRITABLE');
    }

    $db = new PDO('sqlite:' . DB_FILE, null, null, array(
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false
    ));
    $db->exec('PRAGMA busy_timeout = 15000');
    $db->exec('PRAGMA foreign_keys = ON');
    $db->exec('PRAGMA synchronous = FULL');

    $version = (int)$db->query('PRAGMA user_version')->fetchColumn();
    if ($version === 2) {
        m2_out('STATUS=ALREADY_MIGRATED');
        m2_out('SCHEMA_VERSION=2');
        exit;
    }
    if ($version !== 1) {
        throw new RuntimeException('UNSUPPORTED_SCHEMA_VERSION_' . $version);
    }

    foreach (array('auth_users','devices','device_history','projects','project_members') as $table) {
        if (!m2_table_exists($db, $table)) {
            throw new RuntimeException('REQUIRED_TABLE_MISSING_' . $table);
        }
    }

    $requiredDeviceColumns = array('mac','project_name','ip','reported','last_seen','created_at','updated_at');
    $actualDeviceColumns = m2_identifiers($db, 'devices');
    foreach ($requiredDeviceColumns as $column) {
        if (!in_array($column, $actualDeviceColumns, true)) {
            throw new RuntimeException('EXPECTED_DEVICE_COLUMN_MISSING_' . $column);
        }
    }
    if (in_array('project_id', $actualDeviceColumns, true) ||
        in_array('public_ip', $actualDeviceColumns, true) ||
        in_array('security_status', $actualDeviceColumns, true)) {
        throw new RuntimeException('PARTIAL_V2_DEVICE_COLUMNS_DETECTED');
    }

    if (!m2_integrity($db) || !m2_foreign_keys_ok($db)) {
        throw new RuntimeException('SOURCE_DATABASE_CHECK_FAILED');
    }

    m2_out('SOURCE_DATABASE=OK');
    m2_out('SOURCE_SCHEMA_VERSION=1');
    m2_out('DEVICES_BEFORE=' . (int)$db->query('SELECT COUNT(*) FROM devices')->fetchColumn());
    m2_out('DEVICE_HISTORY_BEFORE=' . (int)$db->query('SELECT COUNT(*) FROM device_history')->fetchColumn());
    m2_out('AUTH_USERS_BEFORE=' . (int)$db->query('SELECT COUNT(*) FROM auth_users')->fetchColumn());

    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_POST['run_migration'])) {
        m2_out('MODE=PREVIEW_ONLY');
        m2_out('NO_DATABASE_CHANGES_MADE');
        echo "</pre><form method=\"post\">";
        echo "<input type=\"hidden\" name=\"csrf_token\" value=\"" . htmlspecialchars(admin_csrf_token(), ENT_QUOTES, 'UTF-8') . "\">";
        echo "<label><input type=\"checkbox\" name=\"confirm_migration\" value=\"I_UNDERSTAND\" required> I have verified the backup plan and explicitly authorize migration.</label><br>";
        echo "<button type=\"submit\" name=\"run_migration\" value=\"1\">RUN MIGRATION v1 TO v2</button>";
        echo "</form></body></html>";
        exit;
    }

    admin_verify_csrf();
    if (!isset($_POST['confirm_migration']) || !is_string($_POST['confirm_migration']) || $_POST['confirm_migration'] !== 'I_UNDERSTAND') {
        throw new RuntimeException('EXPLICIT_CONFIRMATION_REQUIRED');
    }

    list($backupFile, $backupDb) = m2_create_backup($db);
    m2_out('BACKUP_FILE=' . $backupFile);
    m2_out('BACKUP_INTEGRITY=OK');

    $deviceCountBefore = (int)$db->query('SELECT COUNT(*) FROM devices')->fetchColumn();
    $historyCountBefore = (int)$db->query('SELECT COUNT(*) FROM device_history')->fetchColumn();
    $authCountBefore = (int)$db->query('SELECT COUNT(*) FROM auth_users')->fetchColumn();

    $db->exec('BEGIN IMMEDIATE');
    try {
        m2_apply_schema($db);
        $db->exec('PRAGMA user_version = 2');

        if (!m2_integrity($db)) {
            throw new RuntimeException('POST_MIGRATION_INTEGRITY_CHECK_FAILED');
        }
        if (!m2_foreign_keys_ok($db)) {
            throw new RuntimeException('POST_MIGRATION_FOREIGN_KEY_CHECK_FAILED');
        }

        if ((int)$db->query('SELECT COUNT(*) FROM devices')->fetchColumn() !== $deviceCountBefore ||
            (int)$db->query('SELECT COUNT(*) FROM device_history')->fetchColumn() !== $historyCountBefore ||
            (int)$db->query('SELECT COUNT(*) FROM auth_users')->fetchColumn() !== $authCountBefore) {
            throw new RuntimeException('EXISTING_DATA_COUNT_CHANGED');
        }

        $db->exec('COMMIT');
    } catch (Throwable $e) {
        if ($db->inTransaction()) {
            $db->rollBack();
        }
        throw $e;
    }

    m2_out('STATUS=SUCCESS');
    m2_out('SCHEMA_VERSION=' . (int)$db->query('PRAGMA user_version')->fetchColumn());
    m2_out('DEVICES_AFTER=' . (int)$db->query('SELECT COUNT(*) FROM devices')->fetchColumn());
    m2_out('DEVICE_HISTORY_AFTER=' . (int)$db->query('SELECT COUNT(*) FROM device_history')->fetchColumn());
    m2_out('AUTH_USERS_AFTER=' . (int)$db->query('SELECT COUNT(*) FROM auth_users')->fetchColumn());
    $tables = $db->query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")->fetchAll(PDO::FETCH_COLUMN);
    m2_out('TABLES=' . implode(',', $tables));
    m2_out('INTEGRITY_CHECK=OK');
    m2_out('FOREIGN_KEY_CHECK=OK');
    m2_out('NEXT_ACTION=REMOVE_THIS_MIGRATION_FILE_FROM_HOST');
    echo '</pre></body></html>';

} catch (Throwable $e) {
    if (isset($db) && $db instanceof PDO && $db->inTransaction()) {
        $db->rollBack();
    }
    error_log('[KP4000 MIGRATE V2] ' . $e->getMessage());
    http_response_code(500);
    m2_out('STATUS=ERROR');
    m2_out('ERROR_CODE=' . preg_replace('/[^A-Z0-9_]/', '_', strtoupper($e->getMessage())));
    m2_out('DATABASE_CHANGES_ROLLED_BACK_IF_TRANSACTION_STARTED=YES');
    m2_out('CHECK_SERVER_ERROR_LOG_FOR_DETAILS');
    echo '</pre></body></html>';
}
