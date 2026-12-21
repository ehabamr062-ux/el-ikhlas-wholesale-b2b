#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();

const argFile = process.argv[2];
if (!argFile) {
    console.error('Usage: node scripts/restore-backup.js <backup-file-path-or-name>');
    process.exit(1);
}

const dbPath = process.env.DATABASE_PATH
    ? path.resolve(process.env.DATABASE_PATH)
    : path.join(__dirname, '..', 'database', 'database.sqlite');
const backupDir = process.env.BACKUP_DIR
    ? path.resolve(process.env.BACKUP_DIR)
    : path.join(path.dirname(dbPath), 'backups');

const sourcePath = path.isAbsolute(argFile) || fs.existsSync(path.resolve(argFile))
    ? path.resolve(argFile)
    : path.join(backupDir, path.basename(argFile));

function verifyIntegrity(filePath) {
    return new Promise((resolve) => {
        const tmpDb = new sqlite3.Database(filePath, sqlite3.OPEN_READONLY, (openErr) => {
            if (openErr) return resolve({ ok: false, error: openErr.message });
            tmpDb.get('PRAGMA integrity_check;', (err, row) => {
                const ok = !err && row && row.integrity_check === 'ok';
                const result = ok
                    ? { ok: true }
                    : { ok: false, error: err ? err.message : (row && row.integrity_check) || 'failed' };
                tmpDb.close(() => resolve(result));
            });
        });
    });
}

(async () => {
    if (!fs.existsSync(sourcePath)) {
        console.error(`ERROR: Backup file not found: ${sourcePath}`);
        process.exit(1);
    }

    const check = await verifyIntegrity(sourcePath);
    if (!check.ok) {
        console.error(`ERROR: Backup file is corrupted or not a valid SQLite DB: ${check.error}`);
        process.exit(1);
    }

    const dbDir = path.dirname(dbPath);
    if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });

    // Save a safety copy of the current DB before overwriting
    let safetyCopy = null;
    if (fs.existsSync(dbPath)) {
        if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true });
        const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
        safetyCopy = path.join(backupDir, `pre_restore_${stamp}.sqlite`);
        fs.copyFileSync(dbPath, safetyCopy);
    }

    // Remove stale WAL/SHM files before restoring snapshot atomically
    const tmpTarget = `${dbPath}.restore.tmp`;
    fs.copyFileSync(sourcePath, tmpTarget);
    for (const suffix of ['-wal', '-shm']) {
        const sidecar = dbPath + suffix;
        if (fs.existsSync(sidecar)) fs.unlinkSync(sidecar);
    }
    fs.renameSync(tmpTarget, dbPath);

    const postCheck = await verifyIntegrity(dbPath);
    if (!postCheck.ok) {
        console.error(`ERROR: Post-restore verification failed: ${postCheck.error}`);
        process.exit(1);
    }

    console.log(`Database restored successfully from ${sourcePath} -> ${dbPath}`);
    if (safetyCopy) console.log(`Safety copy of previous DB saved at: ${safetyCopy}`);
    console.log('NOTE: Restart the Node server process after restoring.');
})().catch((err) => {
    console.error('ERROR:', err.message);
    process.exit(1);
});
