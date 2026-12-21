#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();

const dbPath = process.env.DATABASE_PATH
    ? path.resolve(process.env.DATABASE_PATH)
    : path.join(__dirname, '..', 'database', 'database.sqlite');
const backupDir = process.env.BACKUP_DIR
    ? path.resolve(process.env.BACKUP_DIR)
    : path.join(path.dirname(dbPath), 'backups');
const retentionDays = Math.max(1, parseInt(process.env.BACKUP_RETENTION_DAYS, 10) || 14);
const BACKUP_FILE_RE = /^ikhlas_backup_[\w-]+\.sqlite$/;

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
    if (!fs.existsSync(dbPath)) {
        console.error(`ERROR: Database file not found at ${dbPath}`);
        process.exit(1);
    }
    if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true });

    // Checkpoint WAL before copying for a consistent snapshot
    await new Promise((resolve) => {
        const liveDb = new sqlite3.Database(dbPath, (err) => {
            if (err) return resolve();
            liveDb.run('PRAGMA wal_checkpoint(TRUNCATE);', () => liveDb.close(() => resolve()));
        });
    });

    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const filename = `ikhlas_backup_${stamp}.sqlite`;
    const tmpPath = path.join(backupDir, `.${filename}.tmp`);
    const finalPath = path.join(backupDir, filename);

    fs.copyFileSync(dbPath, tmpPath);
    const check = await verifyIntegrity(tmpPath);
    if (!check.ok) {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
        console.error(`ERROR: Backup integrity check failed: ${check.error}`);
        process.exit(1);
    }
    fs.renameSync(tmpPath, finalPath);

    // Prune backups older than retentionDays
    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    let pruned = 0;
    for (const name of fs.readdirSync(backupDir)) {
        if (!BACKUP_FILE_RE.test(name)) continue;
        const full = path.join(backupDir, name);
        const st = fs.statSync(full);
        if (st.isFile() && st.mtimeMs < cutoff) {
            fs.unlinkSync(full);
            pruned++;
        }
    }

    const size = fs.statSync(finalPath).size;
    console.log(`Backup created successfully: ${finalPath} (${size} bytes, pruned=${pruned})`);
})().catch((err) => {
    console.error('ERROR:', err.message);
    process.exit(1);
});
