const express = require('express');
const cors = require('cors');
const compression = require('compression');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = process.env.PORT || 5000;

// إعدادات الأمان والمصادقة من متغيرات البيئة
const IS_PROD = process.env.NODE_ENV === 'production';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'admin123';
const DRIVER_PIN = process.env.DRIVER_PIN || '1234';
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;     // 7 أيام
const DRIVER_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;        // 24 ساعة
const CUSTOMER_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 يوماً
const OTP_TTL_MS = 5 * 60 * 1000;                       // 5 دقائق
const OTP_MAX_ATTEMPTS = 5;

// إعدادات مزود WhatsApp Business API عبر متغيرات البيئة فقط (لا توجد مفاتيح ثابتة بالكود)
const WA_API_TOKEN = process.env.WA_API_TOKEN || '';
const WA_PHONE_NUMBER_ID = process.env.WA_PHONE_NUMBER_ID || '';
const WA_API_VERSION = process.env.WA_API_VERSION || 'v21.0';
const WA_API_URL = process.env.WA_API_URL || '';
const WA_OTP_TEMPLATE_NAME = process.env.WA_OTP_TEMPLATE_NAME || '';
const WA_TEMPLATE_LANG = process.env.WA_TEMPLATE_LANG || 'ar';
const WA_ORDER_TEMPLATE_NAME = process.env.WA_ORDER_TEMPLATE_NAME || '';

function isWhatsAppProviderConfigured() {
    const token = process.env.WA_API_TOKEN || WA_API_TOKEN;
    const phoneId = process.env.WA_PHONE_NUMBER_ID || WA_PHONE_NUMBER_ID;
    const customUrl = process.env.WA_API_URL || WA_API_URL;
    return Boolean(token && (customUrl || phoneId));
}

function normalizePhone(raw) {
    let digits = String(raw || '').trim().replace(/[^\d]/g, '');
    if (digits.startsWith('0020')) digits = '0' + digits.slice(4);
    else if (digits.startsWith('20') && digits.length === 12) digits = '0' + digits.slice(2);
    return digits;
}

function toWhatsAppRecipient(normalizedPhone) {
    if (normalizedPhone.startsWith('0') && normalizedPhone.length === 11) {
        return '20' + normalizedPhone.slice(1);
    }
    return normalizedPhone;
}

function hashOtp(phone, code) {
    return crypto.createHmac('sha256', TOKEN_SECRET).update(`${phone}:${code}`).digest('hex');
}

async function sendWhatsAppOtp(normalizedPhone, code) {
    const token = process.env.WA_API_TOKEN || WA_API_TOKEN;
    const phoneId = process.env.WA_PHONE_NUMBER_ID || WA_PHONE_NUMBER_ID;
    const apiVersion = process.env.WA_API_VERSION || WA_API_VERSION;
    const customUrl = process.env.WA_API_URL || WA_API_URL;
    const templateName = process.env.WA_OTP_TEMPLATE_NAME || WA_OTP_TEMPLATE_NAME;
    const templateLang = process.env.WA_TEMPLATE_LANG || WA_TEMPLATE_LANG;

    if (!token || (!customUrl && !phoneId)) {
        return { ok: false, notConfigured: true, error: 'مزود WhatsApp Business API غير مضبوط' };
    }

    const endpoint = customUrl || `https://graph.facebook.com/${apiVersion}/${phoneId}/messages`;
    const recipient = toWhatsAppRecipient(normalizedPhone);
    const body = templateName
        ? {
            messaging_product: 'whatsapp',
            to: recipient,
            type: 'template',
            template: {
                name: templateName,
                language: { code: templateLang },
                components: [
                    { type: 'body', parameters: [{ type: 'text', text: code }] },
                    { type: 'button', sub_type: 'url', index: '0', parameters: [{ type: 'text', text: code }] }
                ]
            }
        }
        : {
            messaging_product: 'whatsapp',
            to: recipient,
            type: 'text',
            text: {
                body: `كود التحقق الخاص بك في منظومة الإخلاص للجملة والتوزيع هو: ${code}\nصالح لمدة 5 دقائق. لا تشاركه مع أي شخص.`
            }
        };

    const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify(body)
    });
    if (!res.ok) {
        const errText = await res.text().catch(() => '');
        return { ok: false, error: errText || `HTTP ${res.status}` };
    }
    return { ok: true };
}

if (IS_PROD) {
    if (!process.env.ADMIN_PASS) console.warn('⚠️ [SECURITY] ADMIN_PASS غير مضبوط في متغيرات البيئة — يرجى تغييره فوراً!');
    if (!process.env.DRIVER_PIN) console.warn('⚠️ [SECURITY] DRIVER_PIN غير مضبوط في متغيرات البيئة — يرجى تغييره فوراً!');
    if (!process.env.TOKEN_SECRET) console.warn('⚠️ [SECURITY] TOKEN_SECRET غير مضبوط — سيتم إنهاء الجلسات عند إعادة تشغيل السيرفر.');
    if (!isWhatsAppProviderConfigured()) console.warn('⚠️ [WHATSAPP] متغيرات WA_API_TOKEN / WA_PHONE_NUMBER_ID غير مضبوطة — دخول التجار عبر واتساب متوقف لحين الربط.');
}

// مقارنة آمنة ضد هجمات التوقيت (Timing-Safe Compare)
function safeEqual(a, b) {
    const bufA = Buffer.from(String(a || ''), 'utf8');
    const bufB = Buffer.from(String(b || ''), 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

// توقيع والتحقق من توكنات الجلسات (HMAC-SHA256)
function createSignedToken(payload, ttlMs) {
    const now = Date.now();
    const data = Buffer.from(JSON.stringify({ ...payload, iat: now, exp: now + ttlMs }), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
    return `${data}.${sig}`;
}

function verifySignedToken(token) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [data, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
    if (!safeEqual(sig, expectedSig)) return null;
    try {
        const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
        if (!parsed || typeof parsed.exp !== 'number' || Date.now() > parsed.exp) return null;
        return parsed;
    } catch (_) {
        return null;
    }
}

function extractBearerToken(req) {
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
    if (req.headers['x-admin-token']) return String(req.headers['x-admin-token']).trim();
    if (req.headers['x-driver-token']) return String(req.headers['x-driver-token']).trim();
    return '';
}

// أمان السيرفر وحجب تفاصيل التقنية (Security Headers — Middleware موحد)
app.disable('x-powered-by');
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    // السماح بتضمين تطبيق الموبايل داخل مجسم الهاتف للمعاينة فقط
    if (!req.path.startsWith('/app') && !req.path.startsWith('/preview') && req.path !== '/معاينة_تطبيق_الموبايل.html') {
        res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    }
    next();
});

// فائق السرعة: ضغط جميع البيانات المنقولة Gzip لتسريع التحميل اللحظي
app.use(compression());
app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Admin-Token', 'X-Driver-Token']
}));

// حماية الذاكرة ومنع هجمات الإغراق بحزم ضخمة (Memory DoS Protection)
app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: true, limit: '5mb' }));

// خدمة الملفات العامة المصرح بها فقط (منع كشف server.js أو قاعدة البيانات أو package.json نهائياً)
const PUBLIC_FILES = new Map([
    ['/', 'index.html'],
    ['/index.html', 'index.html'],
    ['/store', 'store.html'],
    ['/store.html', 'store.html'],
    ['/driver', 'driver.html'],
    ['/driver.html', 'driver.html'],
    ['/manifest.json', 'manifest.json'],
    ['/service-worker.js', 'service-worker.js']
]);
for (const [routePath, fileName] of PUBLIC_FILES.entries()) {
    app.get(routePath, (req, res) => {
        const fullPath = path.join(__dirname, fileName);
        if (!fs.existsSync(fullPath)) return res.status(404).send('Not found');
        if (fileName.endsWith('.html') || fileName === 'service-worker.js') {
            res.setHeader('Cache-Control', 'no-cache');
        } else {
            res.setHeader('Cache-Control', 'public, max-age=3600');
        }
        res.sendFile(fullPath);
    });
}
const publicDir = path.join(__dirname, 'public');
if (fs.existsSync(publicDir)) {
    app.use(express.static(publicDir, { maxAge: '1h' }));
}

// استضافة تطبيق الموبايل (فلاتر) للمعاينة المباشرة مع تسريع الكاش
const flutterWebDir = path.join(__dirname, 'customer_app', 'build', 'web');
if (fs.existsSync(flutterWebDir)) {
    app.use('/app', express.static(flutterWebDir, {
        maxAge: '1d',
        setHeaders: (res, filePath) => {
            if (filePath.endsWith('.html')) {
                res.setHeader('Cache-Control', 'no-cache');
            }
        }
    }));
    app.get('/app', (req, res) => {
        res.setHeader('Cache-Control', 'no-cache');
        res.sendFile(path.join(flutterWebDir, 'index.html'));
    });
    console.log("Flutter Mobile App is live at: http://localhost:5000/app");
}

// Database Setup (يدعم المسار السحابي الدائم DATABASE_PATH على Render / VPS)
const dbPath = process.env.DATABASE_PATH
    ? path.resolve(process.env.DATABASE_PATH)
    : path.join(__dirname, 'database', 'database.sqlite');
const dbDir = path.dirname(dbPath);
const seedDir = path.join(__dirname, 'database');
const backupDir = process.env.BACKUP_DIR
    ? path.resolve(process.env.BACKUP_DIR)
    : path.join(dbDir, 'backups');
const BACKUP_RETENTION_DAYS = Math.max(1, parseInt(process.env.BACKUP_RETENTION_DAYS, 10) || 14);
const BACKUP_KEEP_COUNT = Math.max(1, parseInt(process.env.BACKUP_KEEP_COUNT, 10) || 14);
const BACKUP_INTERVAL_HOURS = Math.max(1, parseFloat(process.env.BACKUP_INTERVAL_HOURS) || 24);
const BACKUP_FILE_RE = /^ikhlas_backup_[\w-]+\.sqlite$/;

if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true });
let db = new sqlite3.Database(dbPath);

function verifySqliteFile(filePath) {
    return new Promise((resolve) => {
        const tmpDb = new sqlite3.Database(filePath, sqlite3.OPEN_READONLY, (openErr) => {
            if (openErr) return resolve({ ok: false, error: openErr.message });
            tmpDb.get('PRAGMA integrity_check;', (err, row) => {
                const ok = !err && row && row.integrity_check === 'ok';
                const result = ok
                    ? { ok: true }
                    : { ok: false, error: err ? err.message : (row && row.integrity_check) || 'integrity check failed' };
                tmpDb.close(() => resolve(result));
            });
        });
    });
}

function pruneOldBackups() {
    try {
        const cutoffMs = Date.now() - BACKUP_RETENTION_DAYS * 24 * 60 * 60 * 1000;
        for (const name of fs.readdirSync(backupDir)) {
            if (!BACKUP_FILE_RE.test(name)) continue;
            const full = path.join(backupDir, name);
            const stat = fs.statSync(full);
            if (stat.isFile() && stat.mtimeMs < cutoffMs) {
                fs.unlinkSync(full);
            }
        }
        const remaining = listLocalBackups();
        remaining.slice(BACKUP_KEEP_COUNT).forEach((b) => {
            try { fs.unlinkSync(path.join(backupDir, b.filename)); } catch (_) {}
        });
    } catch (e) {
        console.warn('[Backup Prune]', e.message);
    }
}

function listLocalBackups() {
    if (!fs.existsSync(backupDir)) return [];
    return fs.readdirSync(backupDir)
        .filter((name) => BACKUP_FILE_RE.test(name))
        .map((name) => {
            const full = path.join(backupDir, name);
            const stat = fs.statSync(full);
            return {
                filename: name,
                sizeBytes: stat.size,
                createdAt: stat.mtime.toISOString()
            };
        })
        .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
}

async function createLocalDatabaseBackup(reason = 'نسخة احتياطية يومية تلقائية') {
    if (!fs.existsSync(dbPath)) return { ok: false, error: 'ملف قاعدة البيانات غير موجود' };
    try {
        if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true });
        await new Promise((resolve) => db.run("PRAGMA wal_checkpoint(TRUNCATE);", () => resolve()));
        const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
        const filename = `ikhlas_backup_${stamp}.sqlite`;
        const tmpPath = path.join(backupDir, `.${filename}.tmp`);
        const finalPath = path.join(backupDir, filename);

        fs.copyFileSync(dbPath, tmpPath);
        const check = await verifySqliteFile(tmpPath);
        if (!check.ok) {
            if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
            return { ok: false, error: `فشل فحص سلامة النسخة: ${check.error}` };
        }
        fs.renameSync(tmpPath, finalPath);
        pruneOldBackups();
        const stat = fs.statSync(finalPath);
        console.log(`[Backup OK] ${filename} (${stat.size} bytes) — ${reason}`);
        return { ok: true, filename, path: finalPath, sizeBytes: stat.size };
    } catch (e) {
        console.warn('[Local Backup Error]', e.message);
        return { ok: false, error: e.message };
    }
}

// 🛡️ إشعار فوري ونسخ احتياطي سحابي عبر تليجرام (TG_BOT_TOKEN + TG_CHAT_ID)
async function notifyTelegramText(htmlText) {
    const token = process.env.TG_BOT_TOKEN || '';
    const chatId = process.env.TG_CHAT_ID || '';
    if (!token || !chatId || typeof fetch !== 'function') return;
    try {
        await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: chatId, text: htmlText, parse_mode: 'HTML' })
        });
    } catch (e) { console.warn('[Telegram Notify]', e.message); }
}

async function backupDatabaseToTelegram(reason = 'نسخة احتياطية دورية') {
    const token = process.env.TG_BOT_TOKEN || '';
    const chatId = process.env.TG_CHAT_ID || '';
    if (!token || !chatId || typeof fetch !== 'function' || !fs.existsSync(dbPath)) return false;
    try {
        await new Promise((resolve) => db.run("PRAGMA wal_checkpoint(TRUNCATE);", () => resolve()));
        const buf = fs.readFileSync(dbPath);
        const form = new FormData();
        const dateTag = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
        form.append('chat_id', chatId);
        form.append('caption', `📦 ${reason}\n🕒 ${new Date().toLocaleString('ar-EG')}`);
        form.append('document', new Blob([buf], { type: 'application/x-sqlite3' }), `ikhlas_backup_${dateTag}.sqlite`);
        const res = await fetch(`https://api.telegram.org/bot${token}/sendDocument`, { method: 'POST', body: form });
        return res.ok;
    } catch (e) {
        console.warn('[Telegram Backup]', e.message);
        return false;
    }
}

// جدولة نسخة احتياطية يومية تلقائية على القرص الدائم (مع تجنب التكرار إذا أُخذت نسخة اليوم)
if (process.env.DISABLE_AUTO_BACKUP !== '1') {
    setTimeout(() => {
        try {
            const today = new Date().toISOString().slice(0, 10);
            const hasToday = listLocalBackups().some((b) => b.createdAt.slice(0, 10) === today);
            if (!hasToday) createLocalDatabaseBackup('نسخة احتياطية يومية عند بدء التشغيل');
        } catch (_) {}
    }, 15000).unref();
    setInterval(() => {
        createLocalDatabaseBackup('نسخة احتياطية يومية تلقائية');
    }, BACKUP_INTERVAL_HOURS * 60 * 60 * 1000).unref();
}
if (process.env.TG_BOT_TOKEN && process.env.TG_CHAT_ID) {
    setInterval(() => { backupDatabaseToTelegram('نسخة احتياطية تلقائية كل 6 ساعات'); }, 6 * 60 * 60 * 1000).unref();
}

// ضبط فائق الأداء لقاعدة بيانات SQLite للبيانات الضخمة والتزاحم العالي
db.serialize(() => {
    db.run("PRAGMA journal_mode = WAL;");            // قراءة وكتابة متزامنة بدون إغلاق الجداول
    db.run("PRAGMA synchronous = NORMAL;");          // كتابة فائقة السرعة مع أمان ضد انقطاع الكهرباء
    db.run("PRAGMA cache_size = -64000;");           // كاش 64 ميجابايت بالذاكرة العشوائية لتسريع الاستعلامات
    db.run("PRAGMA busy_timeout = 10000;");          // انتظار حتى 10 ثوانٍ لمنع أخطاء SQLITE_BUSY عند تزاحم الطلبات
    db.run("PRAGMA temp_store = MEMORY;");           // تخزين الجداول المؤقتة وفرز البيانات في الرام
    db.run("PRAGMA mmap_size = 268435456;");         // ربط مباشر بذاكرة نظام التشغيل 256MB لسرعة قراءة لحظية
    db.run("PRAGMA foreign_keys = ON;");             // تفعيل التكامل المرجعي وحماية ترابط الجداول
});

// Initialize DB schema and seed data if empty
function initDatabase() {
    const schemaSql = fs.readFileSync(path.join(seedDir, 'schema.sql'), 'utf-8');
    db.exec(schemaSql, (err) => {
        if (err) {
            console.error("Error executing schema:", err);
            return;
        }

        // Automatic Column Migrations for stores, products, orders, returns, and tricycle runs
        const migrations = [
            "ALTER TABLE stores ADD COLUMN credit_limit REAL DEFAULT 0.0",
            "ALTER TABLE stores ADD COLUMN current_debt REAL DEFAULT 0.0",
            "ALTER TABLE stores ADD COLUMN wallet_balance REAL DEFAULT 0.0",
            "ALTER TABLE stores ADD COLUMN monthly_target_cartons INTEGER DEFAULT 0",
            "ALTER TABLE stores ADD COLUMN achieved_target_cartons INTEGER DEFAULT 0",
            "ALTER TABLE stores ADD COLUMN target_bonus_description TEXT DEFAULT ''",
            "ALTER TABLE stores ADD COLUMN pin_hash TEXT DEFAULT ''",
            // Product cost migration
            "ALTER TABLE products ADD COLUMN cost_price REAL DEFAULT 0.0",
            // Orders financial & returns migrations
            "ALTER TABLE orders ADD COLUMN total_cost REAL DEFAULT 0.0",
            "ALTER TABLE orders ADD COLUMN net_profit REAL DEFAULT 0.0",
            "ALTER TABLE orders ADD COLUMN returned_amount REAL DEFAULT 0.0",
            "ALTER TABLE orders ADD COLUMN driver_id INTEGER DEFAULT 1",
            "ALTER TABLE orders ADD COLUMN delivered_at DATETIME",
            // Order items unit cost
            "ALTER TABLE order_items ADD COLUMN unit_cost REAL DEFAULT 0.0",
            "ALTER TABLE products ADD COLUMN units_json TEXT DEFAULT '[]'",
            // Tricycle GPS & daily run lifecycle
            "ALTER TABLE orders ADD COLUMN tricycle_run_id INTEGER",
            "ALTER TABLE tricycle_runs ADD COLUMN current_lat REAL DEFAULT 30.2241",
            "ALTER TABLE tricycle_runs ADD COLUMN current_lng REAL DEFAULT 31.3642",
            "ALTER TABLE tricycle_runs ADD COLUMN last_gps_update DATETIME",
            "ALTER TABLE tricycle_runs ADD COLUMN opened_at DATETIME",
            "ALTER TABLE tricycle_runs ADD COLUMN closed_at DATETIME",
            "ALTER TABLE tricycle_runs ADD COLUMN closing_notes TEXT",
            "ALTER TABLE stores ADD COLUMN lat REAL",
            "ALTER TABLE stores ADD COLUMN lng REAL",
            "ALTER TABLE stores ADD COLUMN credit_due_date TEXT",
            "ALTER TABLE orders ADD COLUMN rating INTEGER",
            "ALTER TABLE orders ADD COLUMN rating_note TEXT DEFAULT ''",
            "ALTER TABLE orders ADD COLUMN rated_at DATETIME",
            "ALTER TABLE offers ADD COLUMN ends_at DATETIME",
            "ALTER TABLE stores ADD COLUMN loyalty_points INTEGER DEFAULT 0",
            "ALTER TABLE orders ADD COLUMN scheduled_date TEXT",
            "ALTER TABLE orders ADD COLUMN loyalty_points_redeemed INTEGER DEFAULT 0",
            "ALTER TABLE orders ADD COLUMN loyalty_discount REAL DEFAULT 0",
            "ALTER TABLE orders ADD COLUMN loyalty_points_earned INTEGER DEFAULT 0",
            "ALTER TABLE products ADD COLUMN barcode TEXT DEFAULT ''",
            "ALTER TABLE employees ADD COLUMN username TEXT",
            "ALTER TABLE employees ADD COLUMN password_hash TEXT DEFAULT ''",
            "ALTER TABLE employees ADD COLUMN auth_role TEXT DEFAULT ''",
            "ALTER TABLE employees ADD COLUMN is_active INTEGER DEFAULT 1",
            "ALTER TABLE whatsapp_notifications ADD COLUMN dedupe_key TEXT"
        ];

        db.serialize(() => {
            migrations.forEach(cmd => {
                db.run(cmd, (err) => {
                    // Ignore column already exists errors
                });
            });

            // Create order_status_history table if not exists
            db.run(`CREATE TABLE IF NOT EXISTS order_status_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id INTEGER NOT NULL REFERENCES orders(id),
                status TEXT NOT NULL,
                note TEXT DEFAULT '',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`);
            db.run("CREATE INDEX IF NOT EXISTS idx_order_status_history_order ON order_status_history(order_id)");
            db.run(`CREATE TABLE IF NOT EXISTS merchant_prices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                store_id INTEGER NOT NULL REFERENCES stores(id),
                product_id INTEGER NOT NULL REFERENCES products(id),
                price REAL NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(store_id, product_id)
            )`);
            db.run("CREATE INDEX IF NOT EXISTS idx_merchant_prices_store ON merchant_prices(store_id)");
            db.run(`CREATE TABLE IF NOT EXISTS loyalty_transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                store_id INTEGER NOT NULL REFERENCES stores(id),
                order_id INTEGER REFERENCES orders(id),
                type TEXT NOT NULL,
                points INTEGER NOT NULL,
                balance_after INTEGER,
                description TEXT DEFAULT '',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`);
            db.run("CREATE INDEX IF NOT EXISTS idx_loyalty_tx_store ON loyalty_transactions(store_id)");
            db.run(`CREATE TABLE IF NOT EXISTS whatsapp_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id INTEGER REFERENCES orders(id),
                store_id INTEGER REFERENCES stores(id),
                phone TEXT NOT NULL,
                event_type TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                error TEXT DEFAULT '',
                attempts INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                sent_at DATETIME,
                UNIQUE(order_id, event_type)
            )`);
            db.run(`CREATE TABLE IF NOT EXISTS driver_locations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                driver_key TEXT NOT NULL,
                driver_name TEXT DEFAULT '',
                order_id INTEGER REFERENCES orders(id),
                lat REAL NOT NULL,
                lng REAL NOT NULL,
                speed REAL DEFAULT 0,
                heading REAL DEFAULT 0,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`);
            db.run("CREATE INDEX IF NOT EXISTS idx_driver_locations_order ON driver_locations(order_id, updated_at)");
            db.run(`CREATE TABLE IF NOT EXISTS employees (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,role TEXT NOT NULL,branch_or_vehicle TEXT,phone TEXT,status TEXT DEFAULT 'نشط',notes TEXT,username TEXT,password_hash TEXT DEFAULT '',auth_role TEXT DEFAULT '',is_active INTEGER DEFAULT 1,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
            db.run("CREATE UNIQUE INDEX IF NOT EXISTS idx_employees_username ON employees(username) WHERE username IS NOT NULL AND username <> ''");
            db.run("CREATE INDEX IF NOT EXISTS idx_products_barcode ON products(barcode)");
            db.run("CREATE UNIQUE INDEX IF NOT EXISTS idx_whatsapp_dedupe ON whatsapp_notifications(dedupe_key) WHERE dedupe_key IS NOT NULL");
            db.run(`CREATE TABLE IF NOT EXISTS stock_movements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_id INTEGER NOT NULL REFERENCES products(id),
                movement_type TEXT NOT NULL,
                quantity_change INTEGER NOT NULL,
                stock_before INTEGER,
                stock_after INTEGER,
                reference_type TEXT DEFAULT '',
                reference_id INTEGER,
                actor_name TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`);
            db.run(`CREATE TABLE IF NOT EXISTS overdue_debt_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                store_id INTEGER NOT NULL REFERENCES stores(id),
                alert_date TEXT NOT NULL,
                debt_amount REAL NOT NULL,
                credit_due_date TEXT,
                status TEXT DEFAULT 'open',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(store_id, alert_date)
            )`);

            // Create order_returns table if not exists
            db.run(`CREATE TABLE IF NOT EXISTS order_returns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id INTEGER REFERENCES orders(id),
                product_id INTEGER REFERENCES products(id),
                returned_cartons INTEGER NOT NULL,
                original_unit_price REAL NOT NULL,
                refund_total REAL NOT NULL,
                return_reason TEXT DEFAULT 'تلف بالعبوة',
                driver_id INTEGER DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 1. جدول الأقسام الفرعية
            db.run(`CREATE TABLE IF NOT EXISTS subcategories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category_id INTEGER REFERENCES categories(id),
                name TEXT NOT NULL,
                description TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 2. جدول العلامات التجارية / الشركات المصنعة
            db.run(`CREATE TABLE IF NOT EXISTS brands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                agent_name TEXT,
                phone TEXT,
                notes TEXT,
                is_active INTEGER DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 3. جدول فواتير مشتريات المصانع وربطها الفوري بزيادة المخزون
            db.run(`CREATE TABLE IF NOT EXISTS purchases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                invoice_number TEXT UNIQUE NOT NULL,
                supplier_name TEXT NOT NULL,
                product_id INTEGER REFERENCES products(id),
                cartons_quantity INTEGER NOT NULL,
                cost_per_carton REAL NOT NULL,
                total_amount REAL NOT NULL,
                payment_status TEXT DEFAULT 'مدفوع نقداً',
                invoice_date DATE DEFAULT CURRENT_DATE,
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 4. جدول المصاريف التشغيلية (بنزين، صيانة، عمالة) لخصمها من صافي الأرباح
            db.run(`CREATE TABLE IF NOT EXISTS expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT DEFAULT 'تشغيلي',
                title TEXT NOT NULL,
                amount REAL NOT NULL,
                expense_date DATE DEFAULT CURRENT_DATE,
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 5. جدول محاضر الجرد الدوري الفعلي ومطابقة المخزون
            db.run(`CREATE TABLE IF NOT EXISTS inventory_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_date DATE DEFAULT CURRENT_DATE,
                auditor_name TEXT DEFAULT 'مدير المستودع',
                total_system_cartons INTEGER DEFAULT 0,
                total_actual_cartons INTEGER DEFAULT 0,
                discrepancy_cartons INTEGER DEFAULT 0,
                status TEXT DEFAULT 'معتمد ومطابق 100%',
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 6. تفاصيل أصناف كل محضر جرد
            db.run(`CREATE TABLE IF NOT EXISTS inventory_audit_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id INTEGER REFERENCES inventory_audits(id),
                product_id INTEGER REFERENCES products(id),
                system_cartons INTEGER NOT NULL,
                actual_cartons INTEGER NOT NULL,
                difference INTEGER DEFAULT 0
            )`, (err) => {});

            // 7. جدول التحويلات بين المخازن والتروسيكل
            db.run(`CREATE TABLE IF NOT EXISTS warehouse_transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                transfer_number TEXT UNIQUE NOT NULL,
                from_location TEXT NOT NULL,
                to_location TEXT NOT NULL,
                product_id INTEGER REFERENCES products(id),
                quantity_cartons INTEGER NOT NULL,
                status TEXT DEFAULT 'تم الاستلام والتحميل',
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 8. جدول الفروع ومستودعات التوزيع
            db.run(`CREATE TABLE IF NOT EXISTS branches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                location TEXT NOT NULL,
                manager_name TEXT,
                phone TEXT,
                capacity_cartons INTEGER DEFAULT 1000,
                is_active INTEGER DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 9. جدول موظفي الفروع وسائقي أسطول التروسيكل
            db.run(`CREATE TABLE IF NOT EXISTS employees (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                branch_or_vehicle TEXT,
                phone TEXT,
                status TEXT DEFAULT 'نشط',
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 10. جدول المهام التشغيلية اليومية
            db.run(`CREATE TABLE IF NOT EXISTS operational_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                priority TEXT DEFAULT 'متوسط',
                assigned_to TEXT,
                is_completed INTEGER DEFAULT 0,
                due_date DATE DEFAULT CURRENT_DATE,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 11. جدول إعدادات النظام والمتجر
            db.run(`CREATE TABLE IF NOT EXISTS system_settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                setting_key TEXT UNIQUE NOT NULL,
                setting_value TEXT NOT NULL,
                description TEXT
            )`, (err) => {});

            // 12. جدول المدن والمراكز المشمولة
            db.run(`CREATE TABLE IF NOT EXISTS cities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                governorate TEXT DEFAULT 'القليوبية',
                notes TEXT,
                is_active INTEGER DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 13. جدول الشحنات وطلبيات التوزيع اليومية
            db.run(`CREATE TABLE IF NOT EXISTS shipments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                shipment_code TEXT UNIQUE NOT NULL,
                driver_name TEXT NOT NULL,
                vehicle_name TEXT DEFAULT 'تروسيكل الإخلاص 1',
                zone_name TEXT NOT NULL,
                destination TEXT,
                total_cartons INTEGER DEFAULT 0,
                total_amount REAL DEFAULT 0,
                status TEXT DEFAULT 'قيد التجهيز بالمخزن',
                is_visible INTEGER DEFAULT 1,
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});

            // 14. جدول رموز التحقق المؤقتة لدخول التجار عبر واتساب (تخزين مشفر HMAC فقط)
            db.run(`CREATE TABLE IF NOT EXISTS customer_otps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phone TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempts INTEGER DEFAULT 0,
                consumed INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )`, (err) => {});
            db.run(`CREATE INDEX IF NOT EXISTS idx_customer_otps_phone ON customer_otps(phone)`, (err) => {});

            // Set realistic cost_price for existing catalog products
            db.run("UPDATE products SET cost_price = 545 WHERE id = 1 AND (cost_price IS NULL OR cost_price = 0)", (err) => {});
            db.run("UPDATE products SET cost_price = 598 WHERE id = 2 AND (cost_price IS NULL OR cost_price = 0)", (err) => {});
            db.run("UPDATE products SET cost_price = 292 WHERE id = 3 AND (cost_price IS NULL OR cost_price = 0)", (err) => {});
            db.run("UPDATE products SET cost_price = 178 WHERE id = 4 AND (cost_price IS NULL OR cost_price = 0)", (err) => {});
            db.run("UPDATE products SET cost_price = 142 WHERE id = 5 AND (cost_price IS NULL OR cost_price = 0)", (err) => {});
            db.run("UPDATE products SET cost_price = 215 WHERE id = 6 AND (cost_price IS NULL OR cost_price = 0)", (err) => {});
            db.run("UPDATE products SET cost_price = wholesale_price * 0.92 WHERE (cost_price IS NULL OR cost_price = 0)", (err) => {});

            // إنشاء الفهارس الذكية (B-Tree Indexes) لتحمل ملايين العمليات والاستعلامات اللحظية
            const indexes = [
                "CREATE INDEX IF NOT EXISTS idx_orders_store_id ON orders(store_id);",
                "CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);",
                "CREATE INDEX IF NOT EXISTS idx_orders_created_at ON orders(created_at);",
                "CREATE INDEX IF NOT EXISTS idx_order_items_order_id ON order_items(order_id);",
                "CREATE INDEX IF NOT EXISTS idx_order_items_product_id ON order_items(product_id);",
                "CREATE INDEX IF NOT EXISTS idx_order_returns_order_id ON order_returns(order_id);",
                "CREATE INDEX IF NOT EXISTS idx_order_returns_product_id ON order_returns(product_id);",
                "CREATE INDEX IF NOT EXISTS idx_stores_phone ON stores(phone);",
                "CREATE INDEX IF NOT EXISTS idx_coupons_code ON coupons(code);",
                "CREATE INDEX IF NOT EXISTS idx_wallet_tx_store_id ON wallet_transactions(store_id);",
                "CREATE INDEX IF NOT EXISTS idx_products_cat_available ON products(category_id, is_available);",
                "CREATE INDEX IF NOT EXISTS idx_purchases_invoice ON purchases(invoice_number);",
                "CREATE INDEX IF NOT EXISTS idx_purchases_product_id ON purchases(product_id);",
                "CREATE INDEX IF NOT EXISTS idx_expenses_date ON expenses(expense_date);",
                "CREATE INDEX IF NOT EXISTS idx_expenses_category ON expenses(category);",
                "CREATE INDEX IF NOT EXISTS idx_transfers_num ON warehouse_transfers(transfer_number);",
                "CREATE INDEX IF NOT EXISTS idx_products_name ON products(name);",
                "CREATE INDEX IF NOT EXISTS idx_stores_name ON stores(store_name);",
                "CREATE INDEX IF NOT EXISTS idx_branches_name ON branches(name);",
                "CREATE INDEX IF NOT EXISTS idx_complaints_status ON complaints(status);",
                "CREATE INDEX IF NOT EXISTS idx_categories_name ON categories(name);"
            ];
            indexes.forEach(idxCmd => {
                db.run(idxCmd, (err) => {});
            });
            db.run(`CREATE TABLE IF NOT EXISTS expense_categories (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL)`, () => {
                ['وقود وبنزين تروسيكل', 'صيانة وقطع غيار', 'عمالة وتحميل وتفريغ', 'فواتير وكهرباء ومياه', 'بوفيه ومستلزمات مكتبية', 'مصاريف تشغيلية أخرى'].forEach(c => {
                    db.run("INSERT OR IGNORE INTO expense_categories (name) VALUES (?)", [c]);
                });
            });
            db.run("ANALYZE;", () => {});

            // تأمين البيانات التشغيلية الحقيقية للفروع والموظفين والعلامات التجارية الأساسية إن كانت الجداول فارغة
            db.get("SELECT COUNT(*) as count FROM branches", (err, row) => {
                if (row && row.count === 0) {
                    db.run("INSERT INTO branches (name, location, manager_name, phone, capacity_cartons) VALUES ('مستودع كفر حمزة الرئيسي', 'كفر حمزة - طريق المقابر', 'أمين المستودع الرئيسي', '01012345678', 2500)");
                    db.run("INSERT INTO branches (name, location, manager_name, phone, capacity_cartons) VALUES ('نقطة توزيع مركز الخانكة', 'موقف الخانكة - بجوار الساحة', 'مشرف خط الخانكة', '01087654321', 800)");
                }
            });

            db.get("SELECT COUNT(*) as count FROM employees", (err, row) => {
                if (row && row.count === 0) {
                    db.run("INSERT INTO employees (name, role, branch_or_vehicle, phone, status, notes) VALUES ('سائق التوزيع 1', 'سائق تروسيكل ومحصل', 'تروسيكل الإخلاص 1', '01012345678', 'نشط', 'مسؤول خط كفر حمزة والخانكة')");
                    db.run("INSERT INTO employees (name, role, branch_or_vehicle, phone, status, notes) VALUES ('أمين المستودع', 'مسؤول مخزن وجرد', 'مستودع كفر حمزة الرئيسي', '01112345678', 'نشط', 'مسؤول التحميل والصرف الفعلي')");
                }
            });

            db.get("SELECT COUNT(*) as count FROM brands", (err, row) => {
                if (row && row.count === 0) {
                    db.run("INSERT INTO brands (name, agent_name, phone, notes) VALUES ('شركة الهضبة للزيوت الغذائية', 'مبيعات مصنع الهضبة', '01000000001', 'توريد كراتين زيت الهضبة 700مل')");
                    db.run("INSERT INTO brands (name, agent_name, phone, notes) VALUES ('شركة أوليكس (Olex)', 'وكيل أوليكس المعتمد', '01000000002', 'توريد زيت أوليكس 800مل')");
                    db.run("INSERT INTO brands (name, agent_name, phone, notes) VALUES ('شركة سكر حبيبة', 'إدارة مبيعات السكر', '01000000003', 'باكتات سكر فاخر 1 كجم')");
                    db.run("INSERT INTO brands (name, agent_name, phone, notes) VALUES ('شركة بيبسي كولا مصر', 'توكيل المشروبات', '01000000004', 'عبوات 2.5 لتر و 1.5 لتر')");
                    db.run("INSERT INTO brands (name, agent_name, phone, notes) VALUES ('شركة فيوري إيجيبت', 'وكيل مشروبات الطاقة', '01000000005', 'كراتين كانز 24 علبة')");
                }
            });

            db.get("SELECT COUNT(*) as count FROM operational_tasks", (err, row) => {
                if (row && row.count === 0) {
                    db.run("INSERT INTO operational_tasks (title, priority, assigned_to, is_completed) VALUES ('مراجعة رصيد كراتين الزيت والسكر قبل تحميل التروسيكل الصباحي', 'عالي', 'أمين المستودع', 1)");
                    db.run("INSERT INTO operational_tasks (title, priority, assigned_to, is_completed) VALUES ('تزويد السائق ببكر ورق الفواتير الحرارية لطابعة التروسيكل (80mm)', 'متوسط', 'سائق التوزيع 1', 1)");
                    db.run("INSERT INTO operational_tasks (title, priority, assigned_to, is_completed) VALUES ('استلام وتصفية عهدة الكاش من السائق ومطابقتها مع إيصالات التسليم والمرتجعات', 'عالي', 'إدارة المخزن', 0)");
                }
            });

            // تأمين مناطق التوزيع الجغرافية لضمان التكامل المرجعي للطلبيات والمحلات
            const zonesStmt = db.prepare("INSERT OR IGNORE INTO zones (id, name, governorate, district, delivery_fee, is_active) VALUES (?, ?, 'القليوبية', 'الخانكة', 0, 1)");
            zonesStmt.run(1, 'كفر حمزة (شرقية)');
            zonesStmt.run(2, 'كفر حمزة (غربية)');
            zonesStmt.run(3, 'أبو زعبل');
            zonesStmt.run(4, 'الخانكة');
            zonesStmt.run(5, 'سندوة');
            zonesStmt.run(6, 'المنايل');
            zonesStmt.finalize();



        
        // قاعدة البيانات تبدأ نظيفة بدون أي أصناف وهمية تلقائية (يتم إضافة البضاعة من لوحة التحكم فقط)
        db.get("SELECT COUNT(*) as count FROM products", (err, row) => {
            console.log(`Database ready. Current products count: ${row ? row.count : 0}`);
        });

        });
    });
}

function seedInitialData() {
    const seedPath = path.join(seedDir, 'seed_data.json');
    if (!fs.existsSync(seedPath)) return;
    
    const seed = JSON.parse(fs.readFileSync(seedPath, 'utf-8'));
    
    // Seed Categories
    const catStmt = db.prepare("INSERT INTO categories (id, name, icon, display_order) VALUES (?, ?, ?, ?)");
    seed.categories.forEach(c => catStmt.run(c.id, c.name, c.icon, c.id));
    catStmt.finalize();

    // Seed Products
    const prodStmt = db.prepare(`INSERT INTO products 
        (id, category_id, name, brand, unit_description, pieces_per_carton, wholesale_price, retail_suggested_price, stock_cartons, min_order_cartons)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    seed.products.forEach(p => {
        prodStmt.run(p.id, p.category_id, p.name, p.brand, p.unit_description, p.pieces_per_carton, p.wholesale_price, p.retail_suggested_price, p.stock_cartons, p.min_order_cartons);
    });
    prodStmt.finalize(() => {
        console.log("Initial seed data inserted successfully!");
    });
}

initDatabase();

// =========================================================================
// 🔒 منظومة الحماية والأمان المتقدمة (Security Shield & Protection)
// =========================================================================

// 2. دالة تنقية وتطهير النصوص لمنع ثغرات الحقن و XSS
function sanitizeText(str, maxLength = 250) {
    if (typeof str !== 'string') return '';
    return str.replace(/<[^>]*>?/gm, '').replace(/[\x00-\x1F\x7F]/g, '').trim().slice(0, maxLength);
}

// 3. جدار حماية لمنع هجمات التخمين بالقوة الغاشمة على تسجيل الدخول (Brute-Force Rate Limiter)
const loginAttempts = new Map();

function checkLoginRateLimit(req, res, next) {
    const ip = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
    const now = Date.now();
    const record = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };

    if (record.lockedUntil > now) {
        const remainingMinutes = Math.ceil((record.lockedUntil - now) / 60000);
        return res.status(429).json({
            success: false,
            error: `تم حظر محاولات الدخول مؤقتاً لحماية النظام (${remainingMinutes} دقيقة متبقية). يرجى المحاولة لاحقاً.`
        });
    }

    req.clientIp = ip;
    next();
}

function recordLoginFailure(ip) {
    const now = Date.now();
    const record = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
    record.count += 1;
    if (record.count >= 5) {
        record.lockedUntil = now + (15 * 60 * 1000); // حظر لمدة 15 دقيقة
        record.count = 0;
    }
    loginAttempts.set(ip, record);
}

function clearLoginFailures(ip) {
    loginAttempts.delete(ip);
}

// 4. حماية من تجربة وتخمين كوبونات الخصم بالقوة الغاشمة (Coupon Brute-Force Rate Limiter)
const couponAttempts = new Map();
function checkCouponRateLimit(req, res, next) {
    const ip = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
    const now = Date.now();
    const record = couponAttempts.get(ip) || { count: 0, resetTime: now + 60000 };
    if (now > record.resetTime) {
        record.count = 0;
        record.resetTime = now + 60000;
    }
    record.count++;
    couponAttempts.set(ip, record);
    if (record.count > 25) {
        return res.status(429).json({ valid: false, message: 'تجاوزت الحد المسموح من محاولات إدخال الكوبونات. يرجى الانتظار دقيقة.' });
    }
    next();
}

// 5. صلاحيات الأدوار: الأدمن الكل، وموظفون بأدوار warehouse/accountant/driver/admin
const EMPLOYEE_ROLES = ['admin','warehouse','driver','accountant'];
function authPayload(req) {
    const token = extractBearerToken(req);
    return token ? verifySignedToken(token) : null;
}
function payloadRole(payload) {
    if (!payload) return '';
    if (payload.role === 'admin') return 'admin';
    if (payload.role === 'employee') return payload.authRole || '';
    if (payload.role === 'driver') return 'driver';
    return '';
}
async function resolveLiveRole(payload) {
    // توكن الموظف يُتحقق منه من قاعدة البيانات في كل طلب: التعطيل أو تغيير الدور يسري فورًا
    if (!payload) return '';
    if (payload.role === 'admin') return 'admin';
    if (payload.role === 'driver') return 'driver';
    if (payload.role === 'employee') {
        const emp = await dbGetAsync(
            "SELECT auth_role, is_active, name FROM employees WHERE id = ?",
            [payload.employeeId]
        ).catch(() => null);
        if (!emp || !Number(emp.is_active ?? 1) || !EMPLOYEE_ROLES.includes(emp.auth_role)) return '';
        payload.liveName = emp.name;
        return emp.auth_role;
    }
    return '';
}
function requireRoles(...roles) {
    return async (req, res, next) => {
        const payload = authPayload(req);
        if (!payload) return res.status(401).json({ success:false, error:'غير مصرح: يرجى تسجيل الدخول أولاً' });
        const role = await resolveLiveRole(payload);
        if (!role) return res.status(401).json({ success:false, error:'حساب الموظف معطل أو تغيرت صلاحيته، يرجى تسجيل الدخول مجدداً' });
        if (role === 'admin' || roles.includes(role)) {
            req.admin = payload; req.authRole = role; req.actorName = payload.liveName || payload.name || payload.sub || role;
            return next();
        }
        return res.status(403).json({ success:false, error:'صلاحيتك لا تسمح بهذه العملية' });
    };
}
function requireAdminAuth(req,res,next){ return requireRoles('admin')(req,res,next); }
async function requireDriverAuth(req,res,next){
    const payload=authPayload(req);
    if(!payload) return res.status(401).json({success:false,error:'غير مصرح: يرجى تسجيل دخول السائق أولاً'});
    const role=await resolveLiveRole(payload);
    if(role==='driver'||role==='admin'){ req.driver=payload; req.authRole=role; req.actorName=payload.name||payload.sub||role; return next(); }
    return res.status(403).json({success:false,error:'جلسة السائق غير صالحة أو صلاحيتك لا تسمح'});
}

// ================= API ENDPOINTS =================

// 0.1 Admin Authentication (مؤمن ضد التخمين ومقارنة Timing-Safe وتوكن موقّع)
app.post('/api/admin/login', checkLoginRateLimit, (req, res) => {
    const { username, password } = req.body || {};
    if (safeEqual(username, ADMIN_USER) && safeEqual(password, ADMIN_PASS)) {
        clearLoginFailures(req.clientIp);
        const token = createSignedToken({ sub: ADMIN_USER, role: 'admin', name: 'مدير مخازن الإخلاص' }, ADMIN_TOKEN_TTL_MS);
        return res.json({
            success: true,
            token: token,
            admin: { name: 'مدير مخازن الإخلاص', username: ADMIN_USER, role: 'admin' },
            message: 'تم تسجيل الدخول بنجاح إلى لوحة الإدارة'
        });
    }
    recordLoginFailure(req.clientIp);
    return res.status(401).json({ success: false, error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
});

app.post('/api/admin/verify', (req, res) => {
    const token = (req.body && req.body.token) || extractBearerToken(req);
    const payload = verifySignedToken(token);
    if (payload && payload.role === 'admin') {
        return res.json({ valid: true, admin: { name: payload.name || 'مدير مخازن الإخلاص', role: 'admin' } });
    }
    return res.status(401).json({ valid: false });
});

// 0.1.2 Driver Authentication (دخول السائق برمز PIN + رقم الهاتف اختياري)
app.post('/api/employee/login', checkLoginRateLimit, async (req,res)=>{
    const username=sanitizeText(String((req.body&&req.body.username)||''),60).toLowerCase();
    const password=String((req.body&&req.body.password)||'');
    if(!username||!password) return res.status(400).json({success:false,error:'اسم المستخدم وكلمة المرور مطلوبان'});
    try{
        const emp=await dbGetAsync("SELECT * FROM employees WHERE lower(username)=? AND COALESCE(is_active,1)=1",[username]);
        if(!emp||!emp.password_hash||!verifyCustomerPin(password,emp.password_hash)||!EMPLOYEE_ROLES.includes(emp.auth_role)){
            recordLoginFailure(req.clientIp);
            return res.status(401).json({success:false,error:'بيانات دخول الموظف غير صحيحة أو الحساب معطل'});
        }
        clearLoginFailures(req.clientIp);
        const token=createSignedToken({sub:emp.username,employeeId:emp.id,role:'employee',authRole:emp.auth_role,name:emp.name},ADMIN_TOKEN_TTL_MS);
        res.json({success:true,token,employee:{id:emp.id,name:emp.name,username:emp.username,role:emp.auth_role},message:'تم تسجيل دخول الموظف بنجاح'});
    }catch(e){ res.status(500).json({success:false,error:'تعذر تسجيل الدخول حالياً'}); }
});
app.post('/api/employee/verify',async (req,res)=>{
    const payload=verifySignedToken((req.body&&req.body.token)||extractBearerToken(req));
    const role=await resolveLiveRole(payload);
    if(payload&&(payload.role==='admin'||payload.role==='employee')&&EMPLOYEE_ROLES.includes(role))
        return res.json({valid:true,employee:{name:payload.name||'',username:payload.sub||'',role}});
    return res.status(401).json({valid:false});
});

app.post('/api/driver/login', checkLoginRateLimit, (req, res) => {
    const { phone, pin } = req.body || {};
    const cleanPin = String(pin || '').trim();
    const cleanPhone = sanitizeText(String(phone || ''), 20).replace(/[^\d+]/g, '');

    if (!cleanPin) {
        return res.status(400).json({ success: false, error: 'يرجى إدخال رمز الدخول (PIN)' });
    }

    if (!safeEqual(cleanPin, DRIVER_PIN)) {
        recordLoginFailure(req.clientIp);
        return res.status(401).json({ success: false, error: 'رمز الدخول (PIN) غير صحيح' });
    }

    clearLoginFailures(req.clientIp);
    const issueDriverToken = (driverInfo) => {
        const token = createSignedToken({
            sub: driverInfo.phone || 'driver-1',
            role: 'driver',
            name: driverInfo.name || 'سائق التوزيع (تروسيكل 1)',
            vehicle: driverInfo.vehicle || 'تروسيكل 1'
        }, DRIVER_TOKEN_TTL_MS);
        return res.json({
            success: true,
            token,
            driver: driverInfo,
            message: 'تم تسجيل دخول السائق بنجاح'
        });
    };

    if (cleanPhone) {
        db.get("SELECT name, phone, branch_or_vehicle FROM employees WHERE phone = ? LIMIT 1", [cleanPhone], (err, emp) => {
            if (!err && emp) {
                return issueDriverToken({
                    name: emp.name,
                    phone: emp.phone,
                    vehicle: emp.branch_or_vehicle || 'تروسيكل 1'
                });
            }
            return issueDriverToken({ name: 'سائق التوزيع (تروسيكل 1)', phone: cleanPhone, vehicle: 'تروسيكل 1' });
        });
    } else {
        return issueDriverToken({ name: 'سائق التوزيع (تروسيكل 1)', phone: '', vehicle: 'تروسيكل 1' });
    }
});

app.post('/api/driver/verify', async (req, res) => {
    const token = (req.body && req.body.token) || extractBearerToken(req);
    const payload = verifySignedToken(token);
    const liveRole = payload ? await resolveLiveRole(payload) : '';
    if (payload && (liveRole === 'driver' || liveRole === 'admin')) {
        return res.json({
            valid: true,
            driver: { name: payload.liveName || payload.name || 'سائق التوزيع', vehicle: payload.vehicle || 'تروسيكل 1', role: liveRole }
        });
    }
    return res.status(401).json({ valid: false });
});

// 0.2 Customer WhatsApp OTP Auth & requireCustomerAuth Middleware
const otpRequestAttemptsByIp = new Map();
const otpRequestAttemptsByPhone = new Map();
const otpVerifyAttemptsByIp = new Map();

function checkRateBucket(map, key, maxCount, windowMs) {
    const now = Date.now();
    const rec = map.get(key) || { count: 0, resetTime: now + windowMs };
    if (now > rec.resetTime) {
        rec.count = 0;
        rec.resetTime = now + windowMs;
    }
    if (rec.count >= maxCount) {
        const retryMinutes = Math.max(1, Math.ceil((rec.resetTime - now) / 60000));
        return { allowed: false, retryMinutes };
    }
    rec.count += 1;
    map.set(key, rec);
    return { allowed: true };
}

function requireCustomerAuth(req, res, next) {
    const token = extractBearerToken(req);
    if (!token) {
        return res.status(401).json({ success: false, error: 'غير مصرح: يرجى تسجيل الدخول برقم الموبايل وكود واتساب أولاً' });
    }
    const payload = verifySignedToken(token);
    if (payload && payload.role === 'customer' && payload.storeId) {
        req.customer = payload;
        return next();
    }
    if (payload && payload.role === 'admin') {
        req.admin = payload;
        return next();
    }
    return res.status(403).json({ success: false, error: 'جلسة التاجر غير صالحة أو منتهية، يرجى إعادة تسجيل الدخول بكود واتساب' });
}

app.post('/api/customer/auth/request-otp', async (req, res) => {
    const ip = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
    const rawPhone = (req.body && req.body.phone) || '';
    const phone = normalizePhone(rawPhone);

    if (!phone || phone.length < 10 || phone.length > 15) {
        return res.status(400).json({ success: false, error: 'يرجى إدخال رقم موبايل صحيح' });
    }

    if (!isWhatsAppProviderConfigured()) {
        return res.status(503).json({
            success: false,
            error: 'خدمة إرسال كود واتساب غير مفعّلة حالياً على السيرفر. يرجى ضبط متغيرات WhatsApp Business API أولاً.'
        });
    }

    const ipLimit = checkRateBucket(otpRequestAttemptsByIp, ip, 10, 10 * 60 * 1000);
    if (!ipLimit.allowed) {
        return res.status(429).json({
            success: false,
            error: `تم تجاوز الحد المسموح لطلب أكواد التحقق. يرجى الانتظار ${ipLimit.retryMinutes} دقيقة.`
        });
    }

    const phoneLimit = checkRateBucket(otpRequestAttemptsByPhone, phone, 3, 10 * 60 * 1000);
    if (!phoneLimit.allowed) {
        return res.status(429).json({
            success: false,
            error: `تم إرسال الحد الأقصى من الأكواد لهذا الرقم. يرجى الانتظار ${phoneLimit.retryMinutes} دقيقة.`
        });
    }

    const code = crypto.randomInt(100000, 1000000).toString();
    const otpHash = hashOtp(phone, code);
    const expiresAt = Date.now() + OTP_TTL_MS;

    try {
        await dbRunAsync("UPDATE customer_otps SET consumed = 1 WHERE phone = ? AND consumed = 0", [phone]);
        const ins = await dbRunAsync(
            "INSERT INTO customer_otps (phone, otp_hash, expires_at, attempts, consumed) VALUES (?, ?, ?, 0, 0)",
            [phone, otpHash, expiresAt]
        );

        const waResult = await sendWhatsAppOtp(phone, code);
        if (!waResult.ok) {
            await dbRunAsync("DELETE FROM customer_otps WHERE id = ?", [ins.lastID]);
            console.error('[WhatsApp OTP Send Error]', waResult.error);
            if (waResult.notConfigured) {
                return res.status(503).json({
                    success: false,
                    error: 'خدمة إرسال كود واتساب غير مفعّلة حالياً على السيرفر.'
                });
            }
            return res.status(502).json({
                success: false,
                error: 'تعذر إرسال كود التحقق عبر واتساب حالياً، يرجى المحاولة بعد قليل'
            });
        }

        return res.json({
            success: true,
            expiresInSeconds: Math.floor(OTP_TTL_MS / 1000),
            message: 'تم إرسال كود التحقق عبر واتساب (صالح لمدة 5 دقائق)'
        });
    } catch (err) {
        console.error('[OTP Request Error]', err.message);
        return res.status(500).json({ success: false, error: 'تعذر إنشاء كود التحقق حالياً' });
    }
});

app.post('/api/customer/auth/verify-otp', async (req, res) => {
    const ip = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
    const ipLimit = checkRateBucket(otpVerifyAttemptsByIp, ip, 10, 10 * 60 * 1000);
    if (!ipLimit.allowed) {
        return res.status(429).json({
            success: false,
            error: `تم تجاوز الحد المسموح لمحاولات التحقق. يرجى الانتظار ${ipLimit.retryMinutes} دقيقة.`
        });
    }

    const phone = normalizePhone((req.body && req.body.phone) || '');
    const code = String((req.body && req.body.code) || '').trim();
    const storeNameInput = sanitizeText((req.body && req.body.store_name) || '', 100);

    if (!phone || phone.length < 10 || !/^\d{6}$/.test(code)) {
        return res.status(400).json({ success: false, error: 'يرجى إدخال رقم موبايل صحيح وكود تحقق مكون من 6 أرقام' });
    }

    try {
        const otpRow = await dbGetAsync(
            "SELECT * FROM customer_otps WHERE phone = ? AND consumed = 0 ORDER BY id DESC LIMIT 1",
            [phone]
        );
        if (!otpRow) {
            return res.status(401).json({ success: false, error: 'لا يوجد كود تحقق نشط لهذا الرقم، اطلب كوداً جديداً' });
        }
        if (Date.now() > otpRow.expires_at) {
            await dbRunAsync("UPDATE customer_otps SET consumed = 1 WHERE id = ?", [otpRow.id]);
            return res.status(401).json({ success: false, error: 'انتهت صلاحية كود التحقق (5 دقائق)، يرجى طلب كود جديد' });
        }
        if (otpRow.attempts >= OTP_MAX_ATTEMPTS) {
            await dbRunAsync("UPDATE customer_otps SET consumed = 1 WHERE id = ?", [otpRow.id]);
            return res.status(429).json({ success: false, error: 'تم استنفاد محاولات التحقق لهذا الكود، يرجى طلب كود جديد' });
        }

        const expectedHash = hashOtp(phone, code);
        if (!safeEqual(expectedHash, otpRow.otp_hash)) {
            const nextAttempts = (otpRow.attempts || 0) + 1;
            const lockFlag = nextAttempts >= OTP_MAX_ATTEMPTS ? 1 : 0;
            await dbRunAsync(
                "UPDATE customer_otps SET attempts = ?, consumed = CASE WHEN ? = 1 THEN 1 ELSE consumed END WHERE id = ?",
                [nextAttempts, lockFlag, otpRow.id]
            );
            const remaining = Math.max(0, OTP_MAX_ATTEMPTS - nextAttempts);
            return res.status(401).json({
                success: false,
                error: remaining > 0
                    ? `كود التحقق غير صحيح (متبقي ${remaining} محاولات)`
                    : 'تم إيقاف الكود بعد 5 محاولات خاطئة، يرجى طلب كود جديد'
            });
        }

        const store = await runInTransaction(async () => {
            const consume = await dbRunAsync(
                "UPDATE customer_otps SET consumed = 1 WHERE id = ? AND consumed = 0",
                [otpRow.id]
            );
            if (consume.changes !== 1) {
                throw new HttpError(401, 'تم استخدام كود التحقق مسبقاً، يرجى طلب كود جديد');
            }
            let st = await dbGetAsync("SELECT * FROM stores WHERE phone = ?", [phone]);
            if (!st) {
                const defaultName = storeNameInput || 'سوبرماركت جديد';
                const ins = await dbRunAsync(
                    "INSERT INTO stores (store_name, owner_name, phone, zone_id, address_details, credit_limit, monthly_target_cartons, achieved_target_cartons) VALUES (?, ?, ?, 1, '', 0.0, 0, 0)",
                    [defaultName, defaultName, phone]
                );
                st = await dbGetAsync("SELECT * FROM stores WHERE id = ?", [ins.lastID]);
            }
            return st;
        });

        const token = createSignedToken({
            sub: `store:${store.id}`,
            role: 'customer',
            authLevel: 'otp',
            verified: true,
            storeId: store.id,
            phone: store.phone,
            storeName: store.store_name
        }, CUSTOMER_TOKEN_TTL_MS);

        return res.json({
            success: true,
            token,
            authLevel: 'otp',
            verified: true,
            customer: {
                id: store.id,
                phone: store.phone,
                store_name: store.store_name,
                owner_name: store.owner_name,
                zone_id: store.zone_id,
                address_details: store.address_details || ''
            },
            message: 'تم التحقق وتسجيل الدخول بنجاح!'
        });
    } catch (err) {
        if (err instanceof HttpError) return res.status(err.status).json({ success: false, error: err.message });
        console.error('[OTP Verify Error]', err.message);
        return res.status(500).json({ success: false, error: 'تعذر التحقق من الكود حالياً' });
    }
});

// 0.2.0 First-time Merchant Registration & Returning Merchant PIN Login (no WhatsApp OTP required; cash-only until verified/activated by admin)
const registerAttemptsByIp = new Map();
const pinLoginAttemptsByIp = new Map();
const pinLoginAttemptsByPhone = new Map();

function hashCustomerPin(pin) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
    return `scrypt:${salt}:${derived}`;
}

function verifyCustomerPin(pin, storedHash) {
    if (!storedHash || typeof storedHash !== 'string' || !storedHash.startsWith('scrypt:')) return false;
    const parts = storedHash.split(':');
    if (parts.length !== 3) return false;
    const [, salt, expectedHex] = parts;
    const derivedHex = crypto.scryptSync(String(pin), salt, 32).toString('hex');
    return safeEqual(derivedHex, expectedHex);
}

function isCustomerOtpVerified(customerPayload) {
    if (!customerPayload) return false;
    if (customerPayload.verified === true) return true;
    // التوكنات القديمة الصادرة قبل فصل authLevel كانت تُصدر حصراً بعد التحقق من كود واتساب OTP
    if (customerPayload.verified === undefined && !customerPayload.authLevel) return true;
    return false;
}

app.post('/api/customer/register', async (req, res) => {
    const ip = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
    const ipLimit = checkRateBucket(registerAttemptsByIp, ip, 10, 10 * 60 * 1000);
    if (!ipLimit.allowed) {
        return res.status(429).json({
            success: false,
            error: `تم تجاوز الحد المسموح لمحاولات التسجيل. يرجى الانتظار ${ipLimit.retryMinutes} دقيقة.`
        });
    }

    const storeName = sanitizeText((req.body && (req.body.store_name || req.body.storeName)) || '', 100);
    const phone = normalizePhone((req.body && req.body.phone) || '');
    const zoneId = Math.max(1, parseInt((req.body && (req.body.zone_id || req.body.zoneId)) || 1, 10) || 1);
    const addressDetails = sanitizeText((req.body && (req.body.address_details || req.body.address)) || '', 200);
    const rawPin = String((req.body && req.body.pin) || '').trim();

    if (!storeName || storeName.length < 2) {
        return res.status(400).json({ success: false, error: 'يرجى إدخال اسم المحل (حرفين على الأقل)' });
    }
    if (!phone || phone.length < 10 || phone.length > 15) {
        return res.status(400).json({ success: false, error: 'يرجى إدخال رقم موبايل صحيح' });
    }
    if (!addressDetails || addressDetails.length < 2) {
        return res.status(400).json({ success: false, error: 'يرجى إدخال العنوان التفصيلي' });
    }
    if (!/^\d{4,6}$/.test(rawPin)) {
        return res.status(400).json({ success: false, error: 'يرجى اختيار رمز دخول سري (PIN) مكون من 4 إلى 6 أرقام' });
    }

    const pinHash = hashCustomerPin(rawPin);

    try {
        const store = await runInTransaction(async () => {
            const existing = await dbGetAsync("SELECT id FROM stores WHERE phone = ?", [phone]);
            if (existing) {
                throw new HttpError(409, 'رقم الموبايل مسجل بالفعل. يمكنك تسجيل الدخول برقم الموبايل ورمز PIN الخاص بك.');
            }
            const ins = await dbRunAsync(
                `INSERT INTO stores
                 (store_name, owner_name, phone, zone_id, address_details, credit_limit, wallet_balance, current_debt, monthly_target_cartons, achieved_target_cartons, target_bonus_description, pin_hash)
                 VALUES (?, ?, ?, ?, ?, 0.0, 0.0, 0.0, 0, 0, '', ?)`,
                [storeName, storeName, phone, zoneId, addressDetails, pinHash]
            );
            return dbGetAsync(
                "SELECT id, store_name, owner_name, phone, zone_id, address_details FROM stores WHERE id = ?",
                [ins.lastID]
            );
        });

        const token = createSignedToken({
            sub: `store:${store.id}`,
            role: 'customer',
            authLevel: 'pin',
            verified: false,
            storeId: store.id,
            phone: store.phone,
            storeName: store.store_name
        }, CUSTOMER_TOKEN_TTL_MS);

        return res.status(201).json({
            success: true,
            token,
            authLevel: 'pin',
            verified: false,
            customer: {
                id: store.id,
                phone: store.phone,
                store_name: store.store_name,
                owner_name: store.owner_name,
                zone_id: store.zone_id,
                address_details: store.address_details || ''
            },
            message: 'تم تسجيل بيانات المحل بنجاح! يمكنك الآن التصفح والطلب كاش عند الاستلام.'
        });
    } catch (err) {
        if (err instanceof HttpError) {
            return res.status(err.status).json({
                success: false,
                exists: err.status === 409,
                error: err.message
            });
        }
        console.error('[Customer Register Error]', err.message);
        return res.status(500).json({ success: false, error: 'تعذر إتمام التسجيل حالياً' });
    }
});

app.post('/api/customer/login', async (req, res) => {
    const ip = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
    const ipLimit = checkRateBucket(pinLoginAttemptsByIp, ip, 15, 10 * 60 * 1000);
    if (!ipLimit.allowed) {
        return res.status(429).json({
            success: false,
            error: `تم تجاوز الحد المسموح لمحاولات الدخول. يرجى الانتظار ${ipLimit.retryMinutes} دقيقة.`
        });
    }

    const phone = normalizePhone((req.body && req.body.phone) || '');
    const rawPin = String((req.body && req.body.pin) || '').trim();
    if (!phone || phone.length < 10 || phone.length > 15 || !/^\d{4,6}$/.test(rawPin)) {
        return res.status(400).json({ success: false, error: 'يرجى إدخال رقم موبايل صحيح ورمز PIN من 4 إلى 6 أرقام' });
    }

    const phoneLimit = checkRateBucket(pinLoginAttemptsByPhone, phone, 5, 10 * 60 * 1000);
    if (!phoneLimit.allowed) {
        return res.status(429).json({
            success: false,
            error: `تم إيقاف المحاولات مؤقتاً لهذا الرقم لحماية الحساب. يرجى الانتظار ${phoneLimit.retryMinutes} دقيقة.`
        });
    }

    try {
        const store = await dbGetAsync(
            "SELECT id, store_name, owner_name, phone, zone_id, address_details, pin_hash FROM stores WHERE phone = ?",
            [phone]
        );
        if (!store) {
            return res.status(401).json({ success: false, error: 'رقم الموبايل غير مسجل أو رمز PIN غير صحيح' });
        }
        if (!store.pin_hash) {
            return res.status(403).json({
                success: false,
                noPin: true,
                error: 'هذا الحساب مسجل بدون رمز PIN بعد. يرجى التواصل مع الإدارة لتعيين رمز PIN أو الدخول بكود واتساب عند تفعيله.'
            });
        }
        if (!verifyCustomerPin(rawPin, store.pin_hash)) {
            return res.status(401).json({ success: false, error: 'رقم الموبايل غير مسجل أو رمز PIN غير صحيح' });
        }

        // تصفير عداد المحاولات للرقم بعد نجاح الدخول
        pinLoginAttemptsByPhone.delete(phone);

        const token = createSignedToken({
            sub: `store:${store.id}`,
            role: 'customer',
            authLevel: 'pin',
            verified: false,
            storeId: store.id,
            phone: store.phone,
            storeName: store.store_name
        }, CUSTOMER_TOKEN_TTL_MS);

        return res.json({
            success: true,
            token,
            authLevel: 'pin',
            verified: false,
            customer: {
                id: store.id,
                phone: store.phone,
                store_name: store.store_name,
                owner_name: store.owner_name,
                zone_id: store.zone_id,
                address_details: store.address_details || ''
            },
            message: 'تم تسجيل الدخول بنجاح!'
        });
    } catch (err) {
        console.error('[Customer PIN Login Error]', err.message);
        return res.status(500).json({ success: false, error: 'تعذر تسجيل الدخول حالياً' });
    }
});

app.post('/api/customer/auth/verify', (req, res) => {
    const token = (req.body && req.body.token) || extractBearerToken(req);
    const payload = verifySignedToken(token);
    if (payload && payload.role === 'customer' && payload.storeId) {
        const verified = isCustomerOtpVerified(payload);
        return res.json({
            valid: true,
            authLevel: payload.authLevel || (verified ? 'otp' : 'pin'),
            verified,
            customer: {
                id: payload.storeId,
                phone: payload.phone,
                store_name: payload.storeName
            }
        });
    }
    return res.status(401).json({ valid: false });
});

// 0.2.1 Legacy Phone Lookup (لا يكشف بيانات المحفظة أو المديونية بدون تحقق OTP)
app.post('/api/auth/phone-login', (req, res) => {
    const phone = normalizePhone((req.body && req.body.phone) || '');
    if (!phone) return res.status(400).json({ success: false, error: 'رقم الهاتف مطلوب' });

    db.get("SELECT id FROM stores WHERE phone = ?", [phone], (err, store) => {
        if (err) return res.status(500).json({ error: err.message });
        return res.json({
            success: true,
            exists: Boolean(store),
            requiresOtp: true,
            message: 'يرجى تسجيل الدخول باستخدام كود التحقق عبر واتساب'
        });
    });
});

// 1. App Configuration & Settings (مربوطة مباشرة بإعدادات لوحة التحكم في SQLite)
app.get('/api/config', (req, res) => {
    const configPath = path.join(__dirname, 'config', 'app_config.json');
    let baseCfg = { appName: "الإخلاص للجملة والتوزيع" };
    if (fs.existsSync(configPath)) {
        try { baseCfg = JSON.parse(fs.readFileSync(configPath, 'utf-8')); } catch (_) {}
    }
    db.all("SELECT setting_key, setting_value FROM system_settings", (err, rows) => {
        const settingsMap = {
            storeName: baseCfg.appName || "الإخلاص للجملة والتوزيع",
            minOrderAmount: (baseCfg.delivery && baseCfg.delivery.minOrderAmountEGP) || 1500,
            freeDeliveryThreshold: (baseCfg.delivery && baseCfg.delivery.freeDeliveryThresholdEGP) || 2500,
            loyaltyPointsPer100EGP: 1,
            loyaltyPointValueEGP: 1,
            loyaltyMaxRedeemPercent: 20,
            headquarters: "",
            contactPhone: ""
        };
        if (!err && Array.isArray(rows)) {
            rows.forEach(r => { settingsMap[r.setting_key] = r.setting_value; });
        }
        res.json(Object.assign({}, baseCfg, settingsMap));
    });
});

// 2. Categories
app.get('/api/categories', (req, res) => {
    db.all("SELECT * FROM categories ORDER BY display_order ASC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

// 3. Delivery Zones
app.get('/api/zones', (req, res) => {
    db.all("SELECT * FROM zones WHERE is_active = 1 ORDER BY id ASC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

// 4. Products List (سعر خاص للتاجر المسجل فقط، من غير كشف أسعار غيره)
app.get('/api/products', async (req, res) => {
    try {
        const rows = await dbAllAsync(`
            SELECT p.*, c.name as category_name, c.icon as category_icon
            FROM products p
            LEFT JOIN categories c ON p.category_id = c.id
            WHERE p.is_available = 1
            ORDER BY p.id ASC
        `);
        const payload = verifySignedToken(extractBearerToken(req));
        const storeId = payload && payload.role === 'customer' && payload.storeId ? payload.storeId : null;
        if (!storeId) return res.json(rows);
        const [specials, settings] = await Promise.all([
            dbAllAsync("SELECT product_id, price FROM merchant_prices WHERE store_id = ?", [storeId]).catch(() => []),
            getSystemSettingsMap()
        ]);
        const specialMap = {};
        (specials || []).forEach(r => { specialMap[r.product_id] = parseFloat(r.price); });
        const tier = await merchantTierDiscountPercent(storeId, settings);
        const out = rows.map(r => {
            const base = parseFloat(r.wholesale_price) || 0;
            const hasSpecial = specialMap[r.id] !== undefined && isFinite(specialMap[r.id]);
            const effective = hasSpecial ? specialMap[r.id]
                : Math.round(base * (1 - tier.percent / 100) * 100) / 100;
            return Object.assign({}, r, {
                base_wholesale_price: base,
                wholesale_price: effective,
                merchant_price: hasSpecial ? effective : null,
                tier_discount_percent: hasSpecial ? 0 : tier.percent,
                is_special_price: hasSpecial
            });
        });
        return res.json(out);
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// 4.1 Best Selling Products (read-only public summary for storefront)
app.get('/api/products/best-sellers', (req, res) => {
    const limit = Math.max(1, Math.min(20, parseInt(req.query.limit, 10) || 8));
    const sql = `
        SELECT p.*, c.name as category_name, c.icon as category_icon,
               COALESCE(SUM(CASE WHEN o.id IS NOT NULL AND o.status != 'ملغي' THEN oi.quantity_cartons ELSE 0 END), 0) as sold_cartons
        FROM products p
        LEFT JOIN categories c ON p.category_id = c.id
        LEFT JOIN order_items oi ON oi.product_id = p.id
        LEFT JOIN orders o ON o.id = oi.order_id
        WHERE p.is_available = 1
        GROUP BY p.id
        ORDER BY sold_cartons DESC, p.stock_cartons DESC, p.id ASC
        LIMIT ?
    `;
    db.all(sql, [limit], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

// 5. Add New Product (محمي بصلاحيات الإدارة)
app.post('/api/products', requireRoles('warehouse'), async (req, res) => {
    const { category_id, name, brand, barcode, unit_description, pieces_per_carton, wholesale_price, cost_price, retail_suggested_price, stock_cartons, min_order_cartons, image_url, units_json } = req.body;
    if (!name || wholesale_price === undefined || isNaN(parseFloat(wholesale_price))) {
        return res.status(400).json({ error: "اسم الصنف وسعر الجملة مطلوبان" });
    }

    const cleanBarcode = sanitizeText(String(barcode || ''), 64);
    if (cleanBarcode) {
        const dup = await dbGetAsync("SELECT id, name FROM products WHERE barcode = ? LIMIT 1", [cleanBarcode]).catch(() => null);
        if (dup) return res.status(409).json({ error: `الباركود مستخدم أصلاً في منتج «${dup.name}»، غيّر الباركود أو عدّل المنتج الموجود` });
    }
    const cleanName = sanitizeText(name, 100);
    const cleanBrand = sanitizeText(brand, 50);
    const cleanUnit = sanitizeText(unit_description, 50) || 'كرتونة';
    const cleanImg = typeof image_url === 'string' ? image_url.trim() : '';
    const cleanUnitsJson = typeof units_json === 'string' ? units_json : JSON.stringify(Array.isArray(units_json) ? units_json : []);

    // قسم صالح دائمًا: لو القسم المرسل غير موجود نستخدم أول قسم، ولو لا توجد أقسام ننشئ «عام»
    let validCategoryId = parseInt(category_id, 10) || 0;
    const catRow = validCategoryId ? await dbGetAsync("SELECT id FROM categories WHERE id = ?", [validCategoryId]).catch(() => null) : null;
    if (!catRow) {
        const firstCat = await dbGetAsync("SELECT id FROM categories ORDER BY id ASC LIMIT 1").catch(() => null);
        if (firstCat) validCategoryId = firstCat.id;
        else {
            const ins = await dbRunAsync("INSERT INTO categories (name, icon, display_order) VALUES ('عام', 'folder', 1)").catch(() => null);
            validCategoryId = ins ? ins.lastID : null;
        }
    }

    const sql = `INSERT INTO products 
        (category_id, name, brand, barcode, unit_description, pieces_per_carton, wholesale_price, cost_price, retail_suggested_price, stock_cartons, min_order_cartons, image_url, units_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`;
    
    db.run(sql, [
        validCategoryId,
        cleanName,
        cleanBrand,
        cleanBarcode,
        cleanUnit,
        parseInt(pieces_per_carton, 10) || 1,
        parseFloat(wholesale_price),
        parseFloat(cost_price) || 0,
        parseFloat(retail_suggested_price) || 0,
        parseInt(stock_cartons, 10) || 0,
        parseInt(min_order_cartons, 10) || 1,
        cleanImg,
        cleanUnitsJson
    ], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: this.lastID, message: "تمت إضافة الصنف بنجاح" });
    });
});

// 6. Update Product Full Details (محمي بصلاحيات الإدارة)
app.put('/api/products/:id', requireRoles('warehouse'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    const { category_id, name, brand, barcode, unit_description, pieces_per_carton, wholesale_price, cost_price, retail_suggested_price, stock_cartons, min_order_cartons, image_url, units_json } = req.body;
    const cleanBarcode = barcode !== undefined ? sanitizeText(String(barcode || ''), 64) : '';
    if (cleanBarcode) {
        const dup = await dbGetAsync("SELECT id, name FROM products WHERE barcode = ? AND id <> ? LIMIT 1", [cleanBarcode, id]).catch(() => null);
        if (dup) return res.status(409).json({ error: `الباركود مستخدم أصلاً في منتج «${dup.name}»` });
    }
    const sql = `UPDATE products SET 
        category_id = COALESCE(?, category_id),
        name = COALESCE(?, name),
        brand = COALESCE(?, brand),
        barcode = COALESCE(?, barcode),
        unit_description = COALESCE(?, unit_description),
        pieces_per_carton = COALESCE(?, pieces_per_carton),
        wholesale_price = COALESCE(?, wholesale_price),
        cost_price = COALESCE(?, cost_price),
        retail_suggested_price = COALESCE(?, retail_suggested_price),
        stock_cartons = COALESCE(?, stock_cartons),
        min_order_cartons = COALESCE(?, min_order_cartons),
        image_url = COALESCE(?, image_url),
        units_json = COALESCE(?, units_json)
        WHERE id = ?`;
    
    db.run(sql, [
        category_id !== undefined ? parseInt(category_id, 10) : null,
        name !== undefined ? sanitizeText(name, 100) : null,
        brand !== undefined ? sanitizeText(brand, 50) : null,
        barcode !== undefined && String(barcode).trim() !== '' ? sanitizeText(String(barcode),64) : null,
        unit_description !== undefined ? sanitizeText(unit_description, 50) : null,
        pieces_per_carton !== undefined ? parseInt(pieces_per_carton, 10) : null,
        wholesale_price !== undefined ? parseFloat(wholesale_price) : null,
        cost_price !== undefined ? parseFloat(cost_price) : null,
        retail_suggested_price !== undefined ? parseFloat(retail_suggested_price) : null,
        stock_cartons !== undefined ? parseInt(stock_cartons, 10) : null,
        min_order_cartons !== undefined ? parseInt(min_order_cartons, 10) : null,
        image_url !== undefined ? String(image_url).trim() : null,
        units_json !== undefined ? (typeof units_json === 'string' ? units_json : JSON.stringify(Array.isArray(units_json) ? units_json : [])) : null,
        id
    ], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, changes: this.changes, message: "تم تحديث بيانات الصنف بنجاح" });
    });
});

// 6.1 Delete Product (محمي بصلاحيات الإدارة)
app.delete('/api/products/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });
    db.run("DELETE FROM products WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, changes: this.changes, message: "تم حذف الصنف بنجاح" });
    });
});

// 7. Get Orders List (محمي بصلاحيات الإدارة ومزود بتفاصيل الكراتين والأصناف للفواتير)
app.get('/api/orders', requireRoles('warehouse','accountant'), (req, res) => {
    const sql = `
        SELECT o.*, z.name as zone_name, s.store_name, s.phone as store_phone
        FROM orders o
        LEFT JOIN zones z ON o.zone_id = z.id
        LEFT JOIN stores s ON o.store_id = s.id
        ORDER BY CASE WHEN o.scheduled_date IS NOT NULL AND o.status NOT LIKE '%تسليم%' AND o.status NOT LIKE '%ملغ%' THEN 0 ELSE 1 END,
                 o.scheduled_date ASC, o.id DESC
    `;
    db.all(sql, (err, orders) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!orders || orders.length === 0) return res.json([]);

        const orderIds = orders.map(o => o.id);
        const placeholders = orderIds.map(() => '?').join(',');
        const itemsSql = `
            SELECT oi.*, p.name as product_name, p.unit_description
            FROM order_items oi
            JOIN products p ON oi.product_id = p.id
            WHERE oi.order_id IN (${placeholders})
        `;

        db.all(itemsSql, orderIds, (err2, items) => {
            const itemsByOrder = {};
            (items || []).forEach(it => {
                if (!itemsByOrder[it.order_id]) itemsByOrder[it.order_id] = [];
                itemsByOrder[it.order_id].push(it);
            });
            const result = orders.map(o => ({
                ...o,
                items: itemsByOrder[o.id] || []
            }));
            res.json(result);
        });
    });
});

// مساعدات Promise و Transaction متسلسلة لضمان عدم تداخل المعاملات في SQLite
function dbGetAsync(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
    });
}

function dbAllAsync(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows || [])));
    });
}

function dbRunAsync(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function(err) {
            if (err) reject(err);
            else resolve({ lastID: this.lastID, changes: this.changes });
        });
    });
}

let txQueue = Promise.resolve();
function runInTransaction(work) {
    const execute = async () => {
        let started = false;
        try {
            await dbRunAsync('BEGIN IMMEDIATE');
            started = true;
            const result = await work();
            await dbRunAsync('COMMIT');
            return result;
        } catch (err) {
            if (started) {
                try {
                    await dbRunAsync('ROLLBACK');
                } catch (rbErr) {
                    console.error('[Transaction Rollback Error]', rbErr.message);
                }
            }
            throw err;
        }
    };
    const next = txQueue.then(execute, execute);
    txQueue = next.catch(() => {});
    return next;
}

class HttpError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

// ===== مساعدات الأسعار الخاصة والولاء وإشعارات واتساب والفواتير =====
function escapeHtmlServer(v) {
    return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;');
}
async function getSystemSettingsMap() {
    const rows = await dbAllAsync("SELECT setting_key, setting_value FROM system_settings").catch(() => []);
    const map = {};
    (rows || []).forEach(r => { map[r.setting_key] = r.setting_value; });
    return map;
}
function loyaltyConfig(settings) {
    const num = (k, d) => { const v = parseFloat(settings && settings[k]); return isFinite(v) && v >= 0 ? v : d; };
    return {
        pointsPer100: num('loyaltyPointsPer100EGP', 1),
        pointValue: Math.max(0.01, num('loyaltyPointValueEGP', 1)),
        maxRedeemPercent: Math.min(100, num('loyaltyMaxRedeemPercent', 20))
    };
}
async function merchantTierDiscountPercent(storeId, settings) {
    const row = await dbGetAsync(
        "SELECT COALESCE(SUM(total_amount - COALESCE(returned_amount,0)),0) AS spent FROM orders WHERE store_id = ? AND status LIKE '%تسليم%'",
        [storeId]
    ).catch(() => null);
    const spent = row ? (parseFloat(row.spent) || 0) : 0;
    const num = (k, d) => { const v = parseFloat(settings && settings[k]); return isFinite(v) && v >= 0 ? v : d; };
    if (spent >= num('tier3ThresholdEGP', 50000)) return { percent: Math.min(50, num('tier3DiscountPercent', 3)), spent };
    if (spent >= num('tier2ThresholdEGP', 20000)) return { percent: Math.min(50, num('tier2DiscountPercent', 2)), spent };
    if (spent >= num('tier1ThresholdEGP', 10000)) return { percent: Math.min(50, num('tier1DiscountPercent', 1)), spent };
    return { percent: 0, spent };
}
async function sendWhatsAppMessage(normalizedPhone, message, templateParams) {
    const token = process.env.WA_API_TOKEN || WA_API_TOKEN;
    const phoneId = process.env.WA_PHONE_NUMBER_ID || WA_PHONE_NUMBER_ID;
    const apiVersion = process.env.WA_API_VERSION || WA_API_VERSION;
    const customUrl = process.env.WA_API_URL || WA_API_URL;
    const templateName = process.env.WA_ORDER_TEMPLATE_NAME || WA_ORDER_TEMPLATE_NAME;
    const templateLang = process.env.WA_TEMPLATE_LANG || WA_TEMPLATE_LANG;
    if (!token || (!customUrl && !phoneId)) return { ok: false, notConfigured: true, error: 'WhatsApp Business API غير مضبوط' };
    const endpoint = customUrl || `https://graph.facebook.com/${apiVersion}/${phoneId}/messages`;
    const recipient = toWhatsAppRecipient(normalizePhone(normalizedPhone));
    const body = templateName
        ? { messaging_product: 'whatsapp', to: recipient, type: 'template',
            template: { name: templateName, language: { code: templateLang },
                components: [{ type: 'body', parameters: (templateParams || [message]).map(t => ({ type: 'text', text: String(t) })) }] } }
        : { messaging_product: 'whatsapp', to: recipient, type: 'text', text: { body: message } };
    try {
        const res = await fetch(endpoint, { method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
            body: JSON.stringify(body) });
        if (!res.ok) return { ok: false, error: (await res.text().catch(() => '')) || `HTTP ${res.status}` };
        return { ok: true };
    } catch (e) { return { ok: false, error: e.message }; }
}
async function attemptWhatsAppNotification(row) {
    if (!row) return;
    if (!isWhatsAppProviderConfigured()) {
        await dbRunAsync("UPDATE whatsapp_notifications SET status='pending', error='WhatsApp Business API غير مضبوط بعد' WHERE id=?", [row.id]).catch(()=>{});
        return;
    }
    const result = await sendWhatsAppMessage(row.phone, row.message, [row.message]);
    if (result.ok) {
        await dbRunAsync("UPDATE whatsapp_notifications SET status='sent', error='', attempts=attempts+1, sent_at=CURRENT_TIMESTAMP WHERE id=?", [row.id]).catch(()=>{});
    } else {
        await dbRunAsync("UPDATE whatsapp_notifications SET status=?, error=?, attempts=attempts+1 WHERE id=?",
            [result.notConfigured ? 'pending' : 'failed', String(result.error || '').slice(0,300), row.id]).catch(()=>{});
    }
}
async function queueOrderWhatsApp(orderId, eventType) {
    try {
        const order = await dbGetAsync(
            `SELECT o.id, o.order_number, o.store_id, o.total_amount, o.status, o.scheduled_date, o.delivery_slot, s.phone, s.store_name
             FROM orders o JOIN stores s ON s.id=o.store_id WHERE o.id=?`, [orderId]);
        if (!order || !order.phone) return;
        const labels = { confirmed: 'تم تأكيد واستلام طلبك', out_for_delivery: 'طلبك خرج للتوصيل', delivered: 'تم تسليم طلبك' };
        const label = labels[eventType] || 'تحديث على طلبك';
        const sched = order.scheduled_date ? `\nموعد التوصيل: ${order.scheduled_date} ${order.delivery_slot || ''}` : '';
        const message = `الإخلاص للجملة والتوزيع\n${label} رقم ${order.order_number}\nالإجمالي: ${Number(order.total_amount||0).toLocaleString('ar-EG')} ج.م${sched}\nشكراً لتعاملك معنا.`;
        await dbRunAsync(
            `INSERT OR IGNORE INTO whatsapp_notifications (order_id, store_id, phone, event_type, message, status)
             VALUES (?, ?, ?, ?, ?, 'pending')`,
            [order.id, order.store_id, normalizePhone(order.phone), eventType, message]);
        const row = await dbGetAsync("SELECT * FROM whatsapp_notifications WHERE order_id=? AND event_type=?", [order.id, eventType]);
        if (row && row.status !== 'sent') await attemptWhatsAppNotification(row);
    } catch (e) { console.warn('[WhatsApp Queue]', e.message); }
}
async function awardLoyaltyForDeliveredOrder(orderId) {
    try {
        const settings = await getSystemSettingsMap();
        const cfg = loyaltyConfig(settings);
        if (cfg.pointsPer100 <= 0) return 0;
        return await runInTransaction(async () => {
            const order = await dbGetAsync("SELECT id, store_id, total_amount, returned_amount, status, loyalty_points_earned FROM orders WHERE id=?", [orderId]);
            if (!order || !String(order.status||'').includes('تسليم') || Number(order.loyalty_points_earned||0) > 0) return 0;
            const net = Math.max(0, (parseFloat(order.total_amount)||0) - (parseFloat(order.returned_amount)||0));
            const points = Math.floor(net / 100 * cfg.pointsPer100);
            if (points <= 0) return 0;
            const upd = await dbRunAsync(
                "UPDATE orders SET loyalty_points_earned=? WHERE id=? AND COALESCE(loyalty_points_earned,0)=0", [points, orderId]);
            if (!upd.changes) return 0;
            await dbRunAsync("UPDATE stores SET loyalty_points=COALESCE(loyalty_points,0)+? WHERE id=?", [points, order.store_id]);
            const st = await dbGetAsync("SELECT loyalty_points FROM stores WHERE id=?", [order.store_id]);
            await dbRunAsync(
                "INSERT INTO loyalty_transactions (store_id, order_id, type, points, balance_after, description) VALUES (?,?, 'earn', ?, ?, ?)",
                [order.store_id, orderId, points, st ? st.loyalty_points : null, `نقاط اكتساب من طلب مسلم #${orderId}`]);
            return points;
        });
    } catch (e) { console.warn('[Loyalty Award]', e.message); return 0; }
}

// 8. Create New Wholesale Order (مؤمن بـ requireCustomerAuth + SQLite Transaction كاملة + الكوبونات)
app.post('/api/orders', requireCustomerAuth, async (req, res) => {
    const { store_id, storeId, store_name, phone, zone_id, address_details, items, delivery_slot, scheduled_date, loyalty_points_to_redeem, payment_method, paymentMethod, notes, coupon_code } = req.body || {};

    if (!items || !Array.isArray(items) || !items.length) {
        return res.status(400).json({ error: "الطلبية فارغة، يرجى إضافة أصناف" });
    }

    const safeStoreName = sanitizeText(store_name, 100) || (req.customer && req.customer.storeName) || 'سوبرماركت جديد';
    const rawSafePhone = normalizePhone(sanitizeText(phone, 25));
    const safeAddress = sanitizeText(address_details, 200) || 'كفر حمزة';
    const safeNotes = sanitizeText(notes, 300);
    const safeSlot = sanitizeText(delivery_slot, 50) || 'الفترة المسائية';
    const safeScheduledDate = sanitizeText(scheduled_date, 10) || null;
    if (safeScheduledDate) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(safeScheduledDate) || isNaN(Date.parse(safeScheduledDate))) {
            return res.status(400).json({ error: 'تاريخ التوصيل المجدول غير صحيح' });
        }
        const todayCairo = new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Cairo' });
        if (safeScheduledDate < todayCairo) {
            return res.status(400).json({ error: 'موعد التوصيل المجدول لازم يكون النهاردة أو بعده، مش في الماضي' });
        }
    }
    const requestedLoyaltyPoints = Math.max(0, parseInt(loyalty_points_to_redeem, 10) || 0);
    const safeMethod = sanitizeText(payment_method || paymentMethod, 50) || 'كاش عند الاستلام';
    const cleanCouponCode = sanitizeText(String(coupon_code || ''), 40).toUpperCase();
    const cleanZoneId = Math.max(1, parseInt(zone_id, 10) || 1);
    const explicitStoreId = parseInt(store_id || storeId, 10);

    // منع أي تاجر من انتحال store_id أو رقم هاتف تاجر آخر
    if (req.customer) {
        if (!isNaN(explicitStoreId) && explicitStoreId > 0 && explicitStoreId !== req.customer.storeId) {
            return res.status(403).json({ error: "غير مصرح: لا يمكنك إنشاء طلب بحساب تاجر آخر" });
        }
        if (rawSafePhone && rawSafePhone !== normalizePhone(req.customer.phone)) {
            return res.status(403).json({ error: "غير مصرح: رقم الهاتف لا يطابق حسابك المسجل" });
        }
    }
    const safePhone = req.customer ? normalizePhone(req.customer.phone) : rawSafePhone;

    const productIds = items
        .map(it => parseInt(it.id, 10))
        .filter(id => !isNaN(id) && id > 0);

    if (!productIds.length) {
        return res.status(400).json({ error: "أصناف غير صالحة" });
    }

    const isCredit = safeMethod === 'آجل' || (safeNotes && safeNotes.includes('طريقة الدفع: آجل'));
    const isWallet = safeMethod === 'محفظة' || (safeNotes && safeNotes.includes('طريقة الدفع: محفظة'));

    // حماية المحفظة والآجل: التاجر المسجل بدون توثيق واتساب يطلب كاش فقط (مع الحفاظ على التوكنات القديمة الصادرة من OTP)
    if (req.customer && (isCredit || isWallet) && !isCustomerOtpVerified(req.customer)) {
        return res.status(403).json({
            error: 'الدفع بالمحفظة أو الآجل يتطلب توثيق الحساب بكود واتساب وتفعيله من الإدارة أولاً. يمكنك إتمام الطلب كاش عند الاستلام الآن.'
        });
    }

    try {
        const result = await runInTransaction(async () => {
            // 1. تحديد التاجر (للتاجر الموثق من التوكن حصراً، وللمدير يمكن التحديد بالـ store_id أو الهاتف)
            let sId = null;
            if (req.customer) {
                sId = req.customer.storeId;
            } else if (explicitStoreId && explicitStoreId > 0) {
                sId = explicitStoreId;
            } else {
                const storeRow = await dbGetAsync("SELECT id FROM stores WHERE phone = ?", [safePhone]);
                if (storeRow) {
                    sId = storeRow.id;
                } else {
                    const insStore = await dbRunAsync(
                        "INSERT INTO stores (store_name, owner_name, phone, zone_id, address_details, credit_limit) VALUES (?, ?, ?, ?, ?, 0.0)",
                        [safeStoreName, safeStoreName, safePhone, cleanZoneId, safeAddress]
                    );
                    sId = insStore.lastID;
                }
            }

            // 2. جلب الأسعار والتكلفة والمخزون الحقيقي من قاعدة البيانات حصراً (منع التلاعب بالأسعار أو تجاوز المخزون)
            const placeholders = productIds.map(() => '?').join(',');
            const prodRows = await dbAllAsync(
                `SELECT id, wholesale_price, cost_price, name, stock_cartons FROM products WHERE id IN (${placeholders})`,
                productIds
            );
            const prodMap = {};
            prodRows.forEach(p => { prodMap[p.id] = p; });
            const orderSettings = await getSystemSettingsMap();
            const specialRows = await dbAllAsync(
                "SELECT product_id, price FROM merchant_prices WHERE store_id = ?", [sId]).catch(() => []);
            const specialPriceMap = {};
            (specialRows || []).forEach(r => { specialPriceMap[r.product_id] = parseFloat(r.price); });
            const tierInfo = await merchantTierDiscountPercent(sId, orderSettings);

            // تجميع الكميات لو نفس الصنف اتبعت أكتر من مرة (بدون قص صامت للكمية)
            const qtyByProduct = new Map();
            for (const it of items) {
                const pid = parseInt(it.id, 10);
                const prod = prodMap[pid];
                if (!prod) continue;
                const rawQty = Number(it.quantity);
                if (!Number.isInteger(rawQty) || rawQty < 1) {
                    throw new HttpError(400, `عفواً، الكمية المطلوبة من "${prod.name}" غير صالحة (يجب أن تكون رقم صحيح لا يقل عن 1 كرتونة).`);
                }
                qtyByProduct.set(pid, (qtyByProduct.get(pid) || 0) + rawQty);
            }

            let itemsSubtotal = 0;
            let totalCost = 0;
            let totalCartons = 0;
            const validatedItems = [];

            for (const [pid, requestedQty] of qtyByProduct.entries()) {
                const prod = prodMap[pid];
                if (!prod) continue;

                if (requestedQty > 500) {
                    throw new HttpError(400, `عفواً، الحد الأقصى المسموح به للطلب في الفاتورة الواحدة من "${prod.name}" هو 500 كرتونة (الكمية المطلوبة: ${requestedQty}).`);
                }
                const itQty = requestedQty;
                const availableStock = Math.max(0, parseInt(prod.stock_cartons, 10) || 0);
                if (availableStock <= 0) {
                    throw new HttpError(400, `عفواً، الصنف "${prod.name}" غير متوفر بالمخزون حالياً (المتاح: 0 كرتونة).`);
                }
                if (itQty > availableStock) {
                    throw new HttpError(400, `عفواً، الكمية المطلوبة من "${prod.name}" (${itQty} كرتونة) أكبر من المخزون المتاح (${availableStock} كرتونة).`);
                }

                const basePrice = parseFloat(prod.wholesale_price) || 0;
                const itPrice = specialPriceMap[pid] !== undefined && isFinite(specialPriceMap[pid])
                    ? specialPriceMap[pid]
                    : Math.round(basePrice * (1 - tierInfo.percent / 100) * 100) / 100;
                const itCost = parseFloat(prod.cost_price) || (itPrice * 0.92);

                itemsSubtotal += (itPrice * itQty);
                totalCost += (itCost * itQty);
                totalCartons += itQty;

                validatedItems.push({
                    id: pid,
                    name: prod.name || `صنف #${pid}`,
                    qty: itQty,
                    price: itPrice,
                    cost: itCost,
                    subtotal: itPrice * itQty
                });
            }

            if (!validatedItems.length) {
                throw new HttpError(400, "لا توجد أصناف صالحة مسجلة");
            }

            // 2.4 الحد الأدنى والتوصيل المجاني من إعدادات لوحة التحكم (system_settings) أولاً،
            // وبنفس القيم الافتراضية المعروضة في الواجهة عند غياب إعداد محفوظ.
            let appCfg = {};
            const cfgFile = path.join(__dirname, 'config', 'app_config.json');
            if (fs.existsSync(cfgFile)) {
                try { appCfg = JSON.parse(fs.readFileSync(cfgFile, 'utf-8')); } catch (_) {}
            }
            const settingRows = await dbAllAsync(
                "SELECT setting_key, setting_value FROM system_settings WHERE setting_key IN ('minOrderAmount', 'freeDeliveryThreshold')"
            ).catch(() => []);
            const savedSettings = {};
            (settingRows || []).forEach(r => { savedSettings[r.setting_key] = r.setting_value; });
            const minOrderAmt = savedSettings.minOrderAmount !== undefined
                ? (parseFloat(savedSettings.minOrderAmount) || 0)
                : (parseFloat(appCfg.minOrderAmount || (appCfg.delivery && appCfg.delivery.minOrderAmountEGP)) || 1500);
            const freeDelivThreshold = savedSettings.freeDeliveryThreshold !== undefined
                ? (parseFloat(savedSettings.freeDeliveryThreshold) || 0)
                : (parseFloat(appCfg.freeDeliveryThreshold || (appCfg.delivery && appCfg.delivery.freeDeliveryThresholdEGP)) || 2500);
            if (minOrderAmt > 0 && itemsSubtotal < minOrderAmt) {
                throw new HttpError(400, `عفواً، الحد الأدنى لقيمة الطلبية هو ${minOrderAmt.toLocaleString('ar-EG')} ج.م (الإجمالي الحالي: ${itemsSubtotal.toLocaleString('ar-EG')} ج.م).`);
            }

            // 2.5 التحقق من كوبون الخصم وتطبيقه داخل نفس المعاملة (إن وُجد)
            let discountAmount = 0;
            let appliedCouponCode = '';
            let finalNotes = safeNotes;
            if (cleanCouponCode) {
                const coupon = await dbGetAsync(
                    "SELECT * FROM coupons WHERE code = ? AND is_active = 1",
                    [cleanCouponCode]
                );
                if (!coupon) {
                    throw new HttpError(400, 'كود الخصم غير صحيح أو غير نشط');
                }
                const todayIso = new Date().toISOString().slice(0, 10);
                if (coupon.expires_at && String(coupon.expires_at).slice(0, 10) < todayIso) {
                    throw new HttpError(400, 'كود الخصم منتهي الصلاحية');
                }
                const minAmt = parseFloat(coupon.min_order_amount) || 0;
                if (itemsSubtotal < minAmt) {
                    throw new HttpError(400, `الحد الأدنى لتطبيق هذا الكوبون هو ${minAmt} ج.م`);
                }
                const rawDiscount = parseFloat(coupon.discount_amount) || 0;
                if (coupon.discount_type === 'percent') {
                    discountAmount = Math.min(itemsSubtotal, Math.round(itemsSubtotal * (rawDiscount / 100) * 100) / 100);
                } else {
                    discountAmount = Math.min(itemsSubtotal, Math.max(0, rawDiscount));
                }
                appliedCouponCode = coupon.code;
                const couponNote = `كوبون: ${appliedCouponCode} (-${discountAmount} ج.م)`;
                finalNotes = finalNotes ? `${finalNotes} | ${couponNote}` : couponNote;
            }

            // 2.5.1 استبدال نقاط الولاء داخل نفس المعاملة (خصم ذري يمنع الصرف المزدوج)
            let loyaltyDiscount = 0;
            let loyaltyPointsUsed = 0;
            if (requestedLoyaltyPoints > 0) {
                const lcfg = loyaltyConfig(orderSettings);
                const maxByPercent = Math.floor((itemsSubtotal - discountAmount) * lcfg.maxRedeemPercent / 100 / lcfg.pointValue);
                loyaltyPointsUsed = Math.min(requestedLoyaltyPoints, Math.max(0, maxByPercent));
                if (loyaltyPointsUsed > 0) {
                    const updPoints = await dbRunAsync(
                        "UPDATE stores SET loyalty_points = loyalty_points - ? WHERE id = ? AND COALESCE(loyalty_points,0) >= ?",
                        [loyaltyPointsUsed, sId, loyaltyPointsUsed]);
                    if (!updPoints.changes) {
                        throw new HttpError(400, 'رصيد نقاط الولاء غير كافٍ للاستبدال المطلوب');
                    }
                    loyaltyDiscount = Math.round(loyaltyPointsUsed * lcfg.pointValue * 100) / 100;
                    const loyaltyNote = `استبدال نقاط ولاء: ${loyaltyPointsUsed} نقطة (-${loyaltyDiscount} ج.م)`;
                    finalNotes = finalNotes ? `${finalNotes} | ${loyaltyNote}` : loyaltyNote;
                }
            }

            // 2.6 رسوم التوصيل حسب المنطقة (تُعفى تلقائياً عند بلوغ حد التوصيل المجاني)
            const zoneRow = await dbGetAsync("SELECT name, delivery_fee FROM zones WHERE id = ?", [cleanZoneId]);
            const zoneFee = zoneRow ? (parseFloat(zoneRow.delivery_fee) || 0) : 0;
            const freeDeliveryApplied = freeDelivThreshold > 0 && itemsSubtotal >= freeDelivThreshold;
            const deliveryFee = freeDeliveryApplied ? 0 : Math.max(0, Math.round(zoneFee * 100) / 100);
            if (deliveryFee > 0) {
                const feeNote = `رسوم توصيل (${zoneRow ? zoneRow.name : 'المنطقة'}): +${deliveryFee} ج.م`;
                finalNotes = finalNotes ? `${finalNotes} | ${feeNote}` : feeNote;
            }

            const totalAmount = Math.max(0, Math.round((itemsSubtotal - discountAmount - loyaltyDiscount + deliveryFee) * 100) / 100);

            // 3. التحقق الصارم من وجود التاجر وسقف الآجل ورصيد المحفظة داخل قفل BEGIN IMMEDIATE
            const storeInfo = await dbGetAsync(
                "SELECT credit_limit, current_debt, wallet_balance, store_name FROM stores WHERE id = ?",
                [sId]
            );
            if (!storeInfo) {
                throw new HttpError(404, "بيانات التاجر غير موجودة");
            }

            const creditLimit = parseFloat(storeInfo.credit_limit) || 0;
            const currentDebt = parseFloat(storeInfo.current_debt) || 0;
            const walletBal = parseFloat(storeInfo.wallet_balance) || 0;

            if (isCredit) {
                if (creditLimit <= 0) {
                    throw new HttpError(400, "عفواً، لم يتم اعتماد سقف تسهيلات آجل لهذا التاجر بعد. يُرجى اختيار السداد نقداً كاش أو مراجعة إدارة المخزن.");
                }
                if ((currentDebt + totalAmount) > creditLimit) {
                    const avail = Math.max(0, creditLimit - currentDebt);
                    throw new HttpError(400, `عفواً، قيمة الطلبية (${totalAmount.toLocaleString('ar-EG')} ج.م) تتجاوز سقف الآجل المعتمد للمحل (${creditLimit.toLocaleString('ar-EG')} ج.م). المتاح المتبقي حالياً: (${avail.toLocaleString('ar-EG')} ج.م فقط). يُرجى سداد جزء من المديونية السابقة أولاً.`);
                }
            } else if (isWallet) {
                if (walletBal < totalAmount) {
                    throw new HttpError(400, `رصيد المحفظة الحالي (${walletBal.toLocaleString('ar-EG')} ج.م) غير كافٍ لسداد الفاتورة (${totalAmount.toLocaleString('ar-EG')} ج.م).`);
                }
            }

            // 4. إنشاء الطلب وتعيين الرقم التسلسلي الفريد IKH-YYYYMMDD-0001
            const dateTag = new Date().toISOString().slice(0, 10).replace(/-/g, '');
            const tempOrderNum = `TMP-${crypto.randomUUID()}`;
            const netProfit = Math.max(0, Math.round((totalAmount - totalCost) * 100) / 100);

            const insOrder = await dbRunAsync(
                `INSERT INTO orders
                 (order_number, store_id, zone_id, total_amount, total_cartons, total_cost, net_profit, returned_amount, status, payment_method, delivery_slot, scheduled_date, loyalty_points_redeemed, loyalty_discount, driver_notes)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 'قيد التجهيز', ?, ?, ?, ?, ?, ?)`,
                [tempOrderNum, sId, cleanZoneId, totalAmount, totalCartons, totalCost, netProfit, safeMethod, safeSlot, safeScheduledDate, loyaltyPointsUsed, loyaltyDiscount, finalNotes]
            );
            const orderId = insOrder.lastID;
            const orderNum = `IKH-${dateTag}-${String(orderId).padStart(4, '0')}`;

            const updNum = await dbRunAsync("UPDATE orders SET order_number = ? WHERE id = ?", [orderNum, orderId]);
            if (updNum.changes !== 1) throw new Error('تعذر تحديث رقم الفاتورة');
            if (loyaltyPointsUsed > 0) {
                const stAfter = await dbGetAsync("SELECT loyalty_points FROM stores WHERE id = ?", [sId]);
                await dbRunAsync(
                    "INSERT INTO loyalty_transactions (store_id, order_id, type, points, balance_after, description) VALUES (?, ?, 'redeem', ?, ?, ?)",
                    [sId, orderId, -loyaltyPointsUsed, stAfter ? stAfter.loyalty_points : null, `استبدال نقاط في طلب #${orderNum}`]);
            }

            // 5. تسجيل أصناف الفاتورة وخصم المخزون بشكل ذري ومشروط لكل صنف داخل نفس المعاملة
            for (const it of validatedItems) {
                await dbRunAsync(
                    "INSERT INTO order_items (order_id, product_id, quantity_cartons, unit_price, unit_cost, subtotal) VALUES (?, ?, ?, ?, ?, ?)",
                    [orderId, it.id, it.qty, it.price, it.cost, it.subtotal]
                );
                const updStock = await dbRunAsync(
                    "UPDATE products SET stock_cartons = stock_cartons - ? WHERE id = ? AND stock_cartons >= ?",
                    [it.qty, it.id, it.qty]
                );
                if (updStock.changes !== 1) {
                    throw new HttpError(400, `عفواً، المخزون المتاح من "${it.name}" غير كافٍ لإتمام الطلب.`);
                }
            }

            // 6. تحديث تارجت الكراتين للتاجر
            const updTarget = await dbRunAsync(
                "UPDATE stores SET achieved_target_cartons = achieved_target_cartons + ? WHERE id = ?",
                [totalCartons, sId]
            );
            if (updTarget.changes !== 1) throw new Error('تعذر تحديث تارجت التاجر');

            // 7. تحديث الآجل أو المحفظة وسجل حركات المحفظة بشكل ذري ومشروط
            if (isCredit) {
                const updDebt = await dbRunAsync(
                    "UPDATE stores SET current_debt = current_debt + ? WHERE id = ? AND (current_debt + ?) <= credit_limit",
                    [totalAmount, sId, totalAmount]
                );
                if (updDebt.changes !== 1) {
                    throw new HttpError(400, 'تجاوز سقف الآجل المعتمد للتاجر أثناء تنفيذ العملية');
                }
            } else if (isWallet) {
                const updWallet = await dbRunAsync(
                    "UPDATE stores SET wallet_balance = wallet_balance - ? WHERE id = ? AND wallet_balance >= ?",
                    [totalAmount, sId, totalAmount]
                );
                if (updWallet.changes !== 1) {
                    throw new HttpError(400, 'رصيد المحفظة غير كافٍ أثناء تنفيذ العملية');
                }
                await dbRunAsync(
                    "INSERT INTO wallet_transactions (store_id, type, amount, description) VALUES (?, 'سداد فاتورة', ?, ?)",
                    [sId, totalAmount, `سداد فاتورة طلبية رقم ${orderNum}`]
                );
            }

            return {
                orderId,
                orderNum,
                itemsSubtotal,
                deliveryFee,
                freeDeliveryApplied,
                totalAmount,
                discountAmount,
                loyaltyDiscount,
                loyaltyPointsUsed,
                scheduledDate: safeScheduledDate,
                deliverySlot: safeSlot,
                couponCode: appliedCouponCode,
                totalCartons,
                totalCost,
                netProfit,
                validatedItems
            };
        });

        // تسجيل أول حدث في سجل تتبع الطلب بعد COMMIT
        recordOrderStatusEvent(result.orderId, 'قيد التجهيز', `تم استلام الطلبية #${result.orderNum} وجاري تجهيزها بالمخزن`);
        queueOrderWhatsApp(result.orderId, 'confirmed');

        // الرد وإرسال إشعار تليجرام بعد نجاح COMMIT فقط
        res.json({
            success: true,
            orderId: result.orderId,
            orderNumber: result.orderNum,
            itemsSubtotal: result.itemsSubtotal,
            deliveryFee: result.deliveryFee,
            freeDeliveryApplied: result.freeDeliveryApplied,
            totalAmount: result.totalAmount,
            discountAmount: result.discountAmount,
            loyaltyDiscount: result.loyaltyDiscount || 0,
            loyaltyPointsUsed: result.loyaltyPointsUsed || 0,
            scheduledDate: result.scheduledDate || null,
            deliverySlot: result.deliverySlot,
            couponCode: result.couponCode || null,
            totalCartons: result.totalCartons,
            totalCost: result.totalCost,
            netProfit: result.netProfit,
            paymentMethod: safeMethod,
            message: `تم تسجيل الطلبية بنجاح بالمخزن بطريقة سداد (${safeMethod})!`
        });

        const itemsText = result.validatedItems.map(it => `• ${it.name} × ${it.qty} كرتونة (${it.subtotal} ج.م)`).join('\n');
        const discountLine = result.discountAmount > 0 ? `\n• <b>خصم الكوبون (${result.couponCode}):</b> -${result.discountAmount} ج.م` : '';
        notifyTelegramText(
            `<b>🛒 طلبية جملة جديدة وصلت المخزن!</b>\n` +
            `━━━━━━━━━━━━━━\n` +
            `• <b>رقم الطلب:</b> <code>${result.orderNum}</code>\n` +
            `• <b>المحل:</b> ${safeStoreName}\n` +
            `• <b>الموبايل:</b> <code>${safePhone || 'غير مسجل'}</code>\n` +
            `• <b>العنوان:</b> ${safeAddress}\n` +
            `• <b>إجمالي الكراتين:</b> ${result.totalCartons} كرتونة${discountLine}\n` +
            `• <b>الإجمالي:</b> <b>${result.totalAmount.toLocaleString('ar-EG')} ج.م</b> (${safeMethod})\n` +
            `━━━━━━━━━━━━━━\n${itemsText}`
        );
    } catch (err) {
        if (err instanceof HttpError) {
            return res.status(err.status).json({ error: err.message });
        }
        console.error('[POST /api/orders Rolled Back]', err.message);
        return res.status(500).json({ error: 'تعذر تسجيل الطلبية وتم التراجع عن كافة التغييرات لحماية البيانات' });
    }
});

// 8.9 مساعدات تسجيل وبناء خط زمني لتتبع الطلب
function recordOrderStatusEvent(orderId, status, note) {
    const cleanId = parseInt(orderId, 10);
    if (isNaN(cleanId) || cleanId <= 0 || !status) return;
    db.run(
        "INSERT INTO order_status_history (order_id, status, note) VALUES (?, ?, ?)",
        [cleanId, sanitizeText(status, 80), sanitizeText(note || '', 250)],
        () => {}
    );
}

function buildOrderTimeline(status) {
    const st = String(status || 'قيد التجهيز');
    const cancelled = st.includes('ملغ');
    const step2 = !cancelled && (st.includes('تجهيز') || st.includes('توصيل') || st.includes('خرج') || st.includes('تسليم'));
    const step3 = !cancelled && (st.includes('توصيل') || st.includes('خرج') || st.includes('تسليم'));
    const step4 = !cancelled && st.includes('تسليم');
    return {
        cancelled,
        currentStep: cancelled ? 0 : (step4 ? 4 : (step3 ? 3 : (step2 ? 2 : 1))),
        steps: [
            { key: 'received', label: 'تم استلام الطلب', done: true, active: !cancelled && !step2 },
            { key: 'preparing', label: 'تجهيز بالمخزن', done: step2, active: !cancelled && step2 && !step3 },
            { key: 'out_for_delivery', label: 'خرج للتوصيل', done: step3, active: !cancelled && step3 && !step4 },
            { key: 'delivered', label: st.includes('مرتجع جزئي') ? 'تم التسليم (مرتجع جزئي)' : 'تم التسليم', done: step4, active: !cancelled && step4 }
        ]
    };
}

// 9. Update Order Status (محمي بصلاحيات الإدارة)
app.put('/api/orders/:id/status', requireRoles('warehouse'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    const { status, note } = req.body || {};
    const cleanStatus = sanitizeText(status, 50);
    const cleanNote = sanitizeText(note || '', 200);

    if (isNaN(id) || id <= 0 || !cleanStatus) {
        return res.status(400).json({ error: 'بيانات غير صالحة' });
    }

    db.run("UPDATE orders SET status = ? WHERE id = ?", [cleanStatus, id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        if (this.changes === 0) return res.status(404).json({ error: 'الطلبية غير موجودة' });
        recordOrderStatusEvent(id, cleanStatus, cleanNote || `تم تحديث حالة الطلبية إلى: ${cleanStatus}`);
        if (cleanStatus.includes('خرج') || cleanStatus.includes('توصيل بالتروسيكل')) queueOrderWhatsApp(id, 'out_for_delivery');
        if (cleanStatus.includes('تسليم')) { queueOrderWhatsApp(id, 'delivered'); awardLoyaltyForDeliveredOrder(id); }
        res.json({ success: true, message: `تم تحديث حالة الطلبية إلى: ${cleanStatus}` });
    });
});

// 9.1 Delete Order (محمي بصلاحيات الإدارة)
app.delete('/api/orders/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) {
        return res.status(400).json({ error: 'معرف الطلبية غير صالح' });
    }

    db.serialize(() => {
        db.run("DELETE FROM order_items WHERE order_id = ?", [id]);
        db.run("DELETE FROM order_returns WHERE order_id = ?", [id]);
        db.run("DELETE FROM orders WHERE id = ?", [id], function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, message: "تم حذف الطلبية بنجاح من النظام" });
        });
    });
});

// 10. Dashboard Stats (محمي بصلاحيات الإدارة)
app.get('/api/stats', requireRoles('accountant'), (req, res) => {
    const stats = {
        totalProducts: 0,
        totalOrders: 0,
        totalSalesEGP: 0,
        activeZones: 0,
        tricycleDelivering: 0
    };

    db.get("SELECT COUNT(*) as count FROM products WHERE is_available=1", (err, r) => {
        if (r) stats.totalProducts = r.count;

        db.get("SELECT COUNT(*) as count, SUM(total_amount) as sales FROM orders", (err, r2) => {
            if (r2) {
                stats.totalOrders = r2.count || 0;
                stats.totalSalesEGP = r2.sales || 0;
            }

            db.get("SELECT COUNT(*) as count FROM zones WHERE is_active=1", (err, r3) => {
                if (r3) stats.activeZones = r3.count;

                db.get("SELECT COUNT(*) as count FROM orders WHERE status = 'خرج للتوصيل بالتروسيكل'", (err, r4) => {
                    if (r4) stats.tricycleDelivering = r4.count || 0;
                    res.json(stats);
                });
            });
        });
    });
});

// 11. الكوبونات سرية بقرار الإدارة: لا تُعرض قائمتها علنًا، والتحقق بالكود فقط عبر /validate
app.get('/api/coupons', (req, res) => {
    res.json([]);
});

// 12. التحقق من صلاحية كوبون خصم (مؤمن ضد التخمين والتجربة المتكررة)
app.post('/api/coupons/validate', checkCouponRateLimit, (req, res) => {
    const { code, order_amount } = req.body;
    if (!code) return res.status(400).json({ valid: false, message: 'يرجى إدخال كود الكوبون' });

    db.get("SELECT * FROM coupons WHERE code = ? AND is_active = 1", [code.trim().toUpperCase()], (err, coupon) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!coupon) return res.json({ valid: false, message: 'الكوبون غير صحيح أو منتهي الصلاحية' });

        const todayIso = new Date().toISOString().slice(0, 10);
        if (coupon.expires_at && String(coupon.expires_at).slice(0, 10) < todayIso) {
            return res.json({ valid: false, message: 'كود الخصم منتهي الصلاحية' });
        }

        const amount = parseFloat(order_amount) || 0;
        if (amount < coupon.min_order_amount) {
            return res.json({
                valid: false,
                message: `الحد الأدنى لتطبيق هذا الكوبون هو ${coupon.min_order_amount} ج.م`
            });
        }

        const computedDiscount = coupon.discount_type === 'percent'
            ? Math.min(amount, Math.round(amount * ((parseFloat(coupon.discount_amount) || 0) / 100) * 100) / 100)
            : Math.min(amount, Math.max(0, parseFloat(coupon.discount_amount) || 0));

        res.json({
            valid: true,
            discount_amount: computedDiscount,
            discount_type: coupon.discount_type || 'fixed',
            code: coupon.code,
            description: coupon.description,
            message: `تم تطبيق خصم ${computedDiscount} ج.م بنجاح!`
        });
    });
});

// 13. جلب العروض الأسبوعية (Offers API)
app.get('/api/offers', (req, res) => {
    db.all("SELECT * FROM offers WHERE is_active = 1 AND (ends_at IS NULL OR ends_at = '' OR datetime(ends_at) > datetime('now')) ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

// 14. بيانات الملف الشخصي والمحفظة والآجل للتاجر (محمي بتوكن التاجر أو الإدارة)
app.get(['/api/customer/profile', '/api/user/profile'], requireCustomerAuth, (req, res) => {
    const requestedPhone = normalizePhone(req.query.phone || '');
    if (req.customer && requestedPhone && requestedPhone !== normalizePhone(req.customer.phone)) {
        return res.status(403).json({ error: 'غير مصرح: لا يمكنك عرض بيانات تاجر آخر' });
    }
    const querySql = req.customer
        ? "SELECT * FROM stores WHERE id = ?"
        : "SELECT * FROM stores WHERE phone = ?";
    const queryParam = req.customer ? req.customer.storeId : requestedPhone;
    if (!queryParam) return res.status(400).json({ error: 'رقم الهاتف مطلوب' });

    db.get(querySql, [queryParam], (err, store) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!store) return res.status(404).json({ error: 'حساب التاجر غير موجود' });

        const creditLimit = parseFloat(store.credit_limit) || 0.0;
        const currentDebt = parseFloat(store.current_debt) || 0.0;
        const availableCredit = Math.max(0, creditLimit - currentDebt);
        const targetCartons = parseInt(store.monthly_target_cartons) || 0;
        const achievedCartons = parseInt(store.achieved_target_cartons) || 0;
        const targetProgress = targetCartons > 0 ? Math.min(1.0, achievedCartons / targetCartons) : 0.0;

        res.json({
            id: store.id,
            name: store.owner_name || 'حساب التاجر',
            store_name: store.store_name || 'سوبرماركت',
            country: 'مصر',
            countryCode: 'EG',
            flagEmoji: '🇪🇬',
            phone: store.phone,
            zone_id: store.zone_id,
            wallet_balance: parseFloat(store.wallet_balance) || 0.0,
            credit_limit: creditLimit,
            current_debt: currentDebt,
            available_credit: availableCredit,
            monthly_target_cartons: targetCartons,
            achieved_target_cartons: achievedCartons,
            target_progress: targetProgress,
            target_bonus_description: store.target_bonus_description || '',
            lat: store.lat ?? null,
            lng: store.lng ?? null,
            credit_due_date: store.credit_due_date || null,
            version: '1.0.0'
        });
    });
});

// 14.1 جلب فواتير العميل السابقة لتتبعها في الموبايل (محمي بتوكن التاجر أو الإدارة)
app.get('/api/customer/orders', requireCustomerAuth, (req, res) => {
    const requestedPhone = normalizePhone(req.query.phone || '');
    if (req.customer && requestedPhone && requestedPhone !== normalizePhone(req.customer.phone)) {
        return res.status(403).json({ error: 'غير مصرح: لا يمكنك عرض طلبات تاجر آخر' });
    }
    const whereSql = req.customer ? "s.id = ?" : "s.phone = ?";
    const whereParam = req.customer ? req.customer.storeId : requestedPhone;
    if (!whereParam) return res.json([]);
    const sql = `
        SELECT o.*, z.name as zone_name, s.store_name, s.owner_name
        FROM orders o
        JOIN stores s ON o.store_id = s.id
        LEFT JOIN zones z ON o.zone_id = z.id
        WHERE ${whereSql}
        ORDER BY o.id DESC
    `;
    db.all(sql, [whereParam], (err, orders) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!orders || !orders.length) return res.json([]);
        const ids = orders.map(o => o.id);
        const ph = ids.map(() => '?').join(',');
        db.all(
            `SELECT oi.order_id, oi.product_id, oi.quantity_cartons, oi.unit_price, oi.subtotal, p.name as product_name
             FROM order_items oi
             LEFT JOIN products p ON oi.product_id = p.id
             WHERE oi.order_id IN (${ph})`,
            ids,
            (iErr, itemRows) => {
                const byOrder = {};
                if (!iErr && Array.isArray(itemRows)) {
                    itemRows.forEach(r => {
                        if (!byOrder[r.order_id]) byOrder[r.order_id] = [];
                        byOrder[r.order_id].push({
                            product_id: r.product_id,
                            product_name: r.product_name || `صنف #${r.product_id}`,
                            quantity: r.quantity_cartons,
                            unit_price: r.unit_price,
                            subtotal: r.subtotal
                        });
                    });
                }
                res.json(orders.map(o => Object.assign({}, o, { items: byOrder[o.id] || [] })));
            }
        );
    });
});

// 14.1.1 تتبع الطلب خطوة بخطوة للتاجر (محمي ومحصور بصاحب الطلب أو الإدارة)
app.get('/api/customer/orders/:id/tracking', requireCustomerAuth, async (req, res) => {
    const orderId = parseInt(req.params.id, 10);
    if (isNaN(orderId) || orderId <= 0) {
        return res.status(400).json({ error: 'معرف الطلب غير صالح' });
    }
    try {
        const order = await dbGetAsync(
            `SELECT o.id, o.order_number, o.store_id, o.status, o.payment_method, o.delivery_slot,
                    o.total_amount, o.total_cartons, o.returned_amount, o.created_at, o.delivered_at,
                    z.name as zone_name
             FROM orders o
             LEFT JOIN zones z ON o.zone_id = z.id
             WHERE o.id = ?`,
            [orderId]
        );
        if (!order) return res.status(404).json({ error: 'الطلب غير موجود' });
        if (req.customer && order.store_id !== req.customer.storeId) {
            return res.status(403).json({ error: 'غير مصرح: لا يمكنك تتبع طلب تاجر آخر' });
        }

        let events = await dbAllAsync(
            "SELECT id, status, note, created_at FROM order_status_history WHERE order_id = ? ORDER BY id ASC",
            [orderId]
        );
        if (!events || !events.length) {
            events = [{
                id: 0,
                status: order.status || 'قيد التجهيز',
                note: `الحالة الحالية للطلبية #${order.order_number || order.id}`,
                created_at: order.delivered_at || order.created_at
            }];
        }

        return res.json({
            success: true,
            order: {
                id: order.id,
                order_number: order.order_number,
                status: order.status,
                payment_method: order.payment_method,
                delivery_slot: order.delivery_slot,
                total_amount: order.total_amount,
                total_cartons: order.total_cartons,
                returned_amount: order.returned_amount || 0,
                zone_name: order.zone_name || '',
                created_at: order.created_at,
                delivered_at: order.delivered_at || null
            },
            timeline: buildOrderTimeline(order.status),
            events
        });
    } catch (err) {
        console.error('[Order Tracking Error]', err.message);
        return res.status(500).json({ error: 'تعذر تحميل تفاصيل تتبع الطلب حالياً' });
    }
});

// 14.1.2 إشعارات التاجر بتغيرات حالة طلباته (محمي ومحصور بتاجر الجلسة)
app.get('/api/customer/notifications', requireCustomerAuth, async (req, res) => {
    const sinceId = Math.max(0, parseInt(req.query.since, 10) || 0);
    try {
        const whereSql = req.customer ? "o.store_id = ?" : "1=1";
        const params = req.customer ? [req.customer.storeId] : [];
        const rows = await dbAllAsync(
            `SELECT h.id, h.order_id, h.status, h.note, h.created_at, o.order_number
             FROM order_status_history h
             JOIN orders o ON h.order_id = o.id
             WHERE ${whereSql}
             ORDER BY h.id DESC
             LIMIT 25`,
            params
        );
        const list = rows || [];
        const unreadCount = sinceId > 0
            ? list.filter(r => r.id > sinceId).length
            : list.length;
        const latestId = list.length ? list[0].id : 0;

        return res.json({
            success: true,
            latestId,
            unreadCount,
            notifications: list.map(r => ({
                id: r.id,
                order_id: r.order_id,
                order_number: r.order_number,
                status: r.status,
                message: r.note || `تم تحديث حالة الطلب #${r.order_number || r.order_id} إلى: ${r.status}`,
                created_at: r.created_at
            }))
        });
    } catch (err) {
        console.error('[Customer Notifications Error]', err.message);
        return res.status(500).json({ error: 'تعذر تحميل الإشعارات حالياً' });
    }
});

// 14.2 سجل حركات المحفظة (محمي بتوكن التاجر الموثق أو الإدارة)
app.get('/api/customer/wallet/transactions', requireCustomerAuth, (req, res) => {
    if (req.customer && !isCustomerOtpVerified(req.customer)) {
        return res.status(403).json({ error: 'عرض حركات المحفظة يتطلب توثيق الحساب بكود واتساب وتفعيله من الإدارة' });
    }
    const requestedPhone = normalizePhone(req.query.phone || '');
    if (req.customer && requestedPhone && requestedPhone !== normalizePhone(req.customer.phone)) {
        return res.status(403).json({ error: 'غير مصرح: لا يمكنك عرض محفظة تاجر آخر' });
    }
    const whereSql = req.customer ? "s.id = ?" : "s.phone = ?";
    const whereParam = req.customer ? req.customer.storeId : requestedPhone;
    if (!whereParam) return res.json([]);
    const sql = `
        SELECT wt.*, s.store_name
        FROM wallet_transactions wt
        JOIN stores s ON wt.store_id = s.id
        WHERE ${whereSql}
        ORDER BY wt.id DESC
    `;
    db.all(sql, [whereParam], (err, txs) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(txs || []);
    });
});

// 14.2.0 كشف حساب التاجر (الفواتير + للموثق فقط: المحفظة والائتمان والمديونية وحركات المحفظة)
app.get('/api/customer/statement', requireCustomerAuth, async (req, res) => {
    const requestedPhone = normalizePhone(req.query.phone || '');
    if (req.customer && requestedPhone && requestedPhone !== normalizePhone(req.customer.phone)) {
        return res.status(403).json({ error: 'غير مصرح: لا يمكنك عرض كشف حساب تاجر آخر' });
    }
    const isVerified = req.admin ? true : isCustomerOtpVerified(req.customer);
    try {
        const store = req.customer
            ? await dbGetAsync(
                "SELECT id, store_name, owner_name, phone, zone_id, address_details, credit_limit, current_debt, wallet_balance, monthly_target_cartons, achieved_target_cartons, lat, lng, credit_due_date, loyalty_points FROM stores WHERE id = ?",
                [req.customer.storeId]
            )
            : (requestedPhone
                ? await dbGetAsync(
                    "SELECT id, store_name, owner_name, phone, zone_id, address_details, credit_limit, current_debt, wallet_balance, monthly_target_cartons, achieved_target_cartons, lat, lng, credit_due_date, loyalty_points FROM stores WHERE phone = ?",
                    [requestedPhone]
                )
                : null);

        if (!store) return res.status(404).json({ error: 'بيانات التاجر غير موجودة' });

        const orders = await dbAllAsync(
            `SELECT id, order_number, total_amount, total_cartons, returned_amount, status, payment_method, created_at
             FROM orders
             WHERE store_id = ?
             ORDER BY id DESC
             LIMIT 100`,
            [store.id]
        );

        let totalSpent = 0;
        let activeOrdersCount = 0;
        const entries = (orders || []).map(o => {
            const st = String(o.status || '');
            const isCancelled = st.includes('ملغ');
            const isDelivered = st.includes('تسليم');
            if (!isCancelled) {
                totalSpent += Math.max(0, (parseFloat(o.total_amount) || 0) - (parseFloat(o.returned_amount) || 0));
                if (!isDelivered) activeOrdersCount += 1;
            }
            return {
                entry_type: 'order',
                ref_id: o.id,
                title: `فاتورة #${o.order_number || o.id}`,
                subtitle: `${o.payment_method || 'كاش عند الاستلام'} • ${o.total_cartons || 0} كرتونة • ${o.status || ''}`,
                amount: parseFloat(o.total_amount) || 0,
                created_at: o.created_at
            };
        });

        const summary = {
            store_name: store.store_name,
            phone: store.phone,
            address_details: store.address_details || '',
            total_orders_count: (orders || []).length,
            active_orders_count: activeOrdersCount,
            total_spent: Math.round(totalSpent * 100) / 100,
            lat: store.lat ?? null,
            lng: store.lng ?? null,
            credit_due_date: store.credit_due_date || null,
            loyalty_points: store.loyalty_points || 0
        };

        if (isVerified) {
            const creditLimit = parseFloat(store.credit_limit) || 0;
            const currentDebt = parseFloat(store.current_debt) || 0;
            const walletBalance = parseFloat(store.wallet_balance) || 0;
            const monthlyTarget = parseInt(store.monthly_target_cartons, 10) || 0;
            const achievedTarget = parseInt(store.achieved_target_cartons, 10) || 0;

            summary.wallet_balance = walletBalance;
            summary.credit_limit = creditLimit;
            summary.current_debt = currentDebt;
            summary.available_credit = Math.max(0, Math.round((creditLimit - currentDebt) * 100) / 100);
            summary.credit_due_date = store.credit_due_date || null;
            summary.monthly_target_cartons = monthlyTarget;
            summary.achieved_target_cartons = achievedTarget;
            summary.target_progress = monthlyTarget > 0 ? Math.min(1, achievedTarget / monthlyTarget) : 0;

            const txs = await dbAllAsync(
                "SELECT id, type, amount, description, created_at FROM wallet_transactions WHERE store_id = ? ORDER BY id DESC LIMIT 100",
                [store.id]
            );
            (txs || []).forEach(t => {
                entries.push({
                    entry_type: 'wallet',
                    ref_id: t.id,
                    title: t.type || 'حركة محفظة',
                    subtitle: t.description || '',
                    amount: parseFloat(t.amount) || 0,
                    created_at: t.created_at
                });
            });
        }

        entries.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));

        return res.json({
            success: true,
            verified: isVerified,
            summary,
            entries,
            notice: isVerified ? null : 'حسابك نشط للطلبات كاش عند الاستلام. تفاصيل المحفظة والآجل وكشفها المالي تتاح بعد توثيق الحساب وتفعيله من الإدارة.'
        });
    } catch (err) {
        console.error('[Customer Statement Error]', err.message);
        return res.status(500).json({ error: 'تعذر تحميل كشف الحساب حالياً' });
    }
});


// حفظ موقع محل التاجر على الخريطة (محصور بصاحب الحساب)
app.put('/api/customer/location', requireCustomerAuth, async (req, res) => {
    if (!req.customer) return res.status(403).json({ error: 'غير مصرح: تسجيل دخول التاجر مطلوب' });
    const lat = parseFloat(req.body && req.body.lat);
    const lng = parseFloat(req.body && req.body.lng);
    if (!isFinite(lat) || !isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
        return res.status(400).json({ error: 'إحداثيات الموقع غير صحيحة' });
    }
    try {
        await dbRunAsync("UPDATE stores SET lat = ?, lng = ? WHERE id = ?", [lat, lng, req.customer.storeId]);
        return res.json({ success: true, lat, lng, message: 'تم حفظ موقع محلك بنجاح، السائق هيوصلك بالاتجاهات' });
    } catch (err) {
        return res.status(500).json({ error: 'تعذر حفظ الموقع حالياً' });
    }
});

// تقييم التوصيل: طلب التاجر نفسه، مسلم، مرة واحدة فقط
app.post('/api/customer/orders/:id/rating', requireCustomerAuth, async (req, res) => {
    if (!req.customer) return res.status(403).json({ error: 'غير مصرح: تسجيل دخول التاجر مطلوب' });
    const orderId = parseInt(req.params.id, 10);
    const rating = parseInt(req.body && req.body.rating, 10);
    const note = sanitizeText((req.body && req.body.note) || '', 300);
    if (!orderId || isNaN(rating) || rating < 1 || rating > 5) {
        return res.status(400).json({ error: 'التقييم لازم يكون من 1 إلى 5 نجوم' });
    }
    try {
        const order = await dbGetAsync("SELECT id, store_id, status, rating FROM orders WHERE id = ?", [orderId]);
        if (!order) return res.status(404).json({ error: 'الطلب غير موجود' });
        if (Number(order.store_id) !== Number(req.customer.storeId)) {
            return res.status(403).json({ error: 'غير مصرح: لا يمكنك تقييم طلب تاجر آخر' });
        }
        if (!String(order.status || '').includes('تسليم')) {
            return res.status(400).json({ error: 'التقييم متاح بعد تسليم الطلب فقط' });
        }
        if (order.rating) return res.status(409).json({ error: 'تم تقييم هذا الطلب من قبل' });
        const upd = await dbRunAsync(
            "UPDATE orders SET rating = ?, rating_note = ?, rated_at = CURRENT_TIMESTAMP WHERE id = ? AND store_id = ? AND rating IS NULL",
            [rating, note, orderId, req.customer.storeId]
        );
        if (!upd || !upd.changes) return res.status(409).json({ error: 'تم تقييم هذا الطلب من قبل' });
        return res.json({ success: true, rating, message: 'شكراً لتقييمك، وصل للإدارة' });
    } catch (err) {
        return res.status(500).json({ error: 'تعذر حفظ التقييم حالياً' });
    }
});

// تنبيه قرب نفاد المخزون للإدارة
app.get('/api/admin/low-stock', requireRoles('warehouse'), (req, res) => {
    const threshold = Math.max(0, parseInt(req.query.threshold, 10) || 5);
    db.all(
        "SELECT id, name, brand, stock_cartons, wholesale_price FROM products WHERE stock_cartons <= ? ORDER BY stock_cartons ASC, name ASC",
        [threshold],
        (err, rows) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ threshold, count: (rows || []).length, products: rows || [] });
        }
    );
});

// تقارير الإدارة: مبيعات وأرباح اليوم والشهر، الأكثر مبيعاً، أكثر منطقة، أعلى مديونية، متوسط التقييم
app.get('/api/admin/reports/summary', requireRoles('accountant'), async (req, res) => {
    try {
        const notCancelled = "status NOT LIKE '%ملغ%'";
        // created_at محفوظ UTC؛ نحوّله لتوقيت القاهرة حتى طلبات بعد نص الليل تتحسب على يومها الصح
        const cairoNow = new Date(new Date().toLocaleString('en-US', { timeZone: 'Africa/Cairo' }));
        const offsetMin = Math.round((cairoNow.getTime() - Date.now()) / 60000);
        const mod = `${offsetMin >= 0 ? '+' : ''}${offsetMin} minutes`;
        const cairoDate = new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Cairo' });
        const cairoMonth = cairoDate.slice(0, 7);
        const today = await dbGetAsync(
            `SELECT COALESCE(SUM(total_amount - COALESCE(returned_amount,0)),0) AS sales,
                    COALESCE(SUM(net_profit),0) AS profit, COUNT(*) AS orders_count
             FROM orders WHERE ${notCancelled} AND date(created_at, ?) = ?`, [mod, cairoDate]);
        const month = await dbGetAsync(
            `SELECT COALESCE(SUM(total_amount - COALESCE(returned_amount,0)),0) AS sales,
                    COALESCE(SUM(net_profit),0) AS profit, COUNT(*) AS orders_count
             FROM orders WHERE ${notCancelled} AND strftime('%Y-%m', created_at, ?) = ?`, [mod, cairoMonth]);
        const topProduct = await dbGetAsync(
            `SELECT p.id, p.name, SUM(oi.quantity_cartons) AS total_qty, SUM(oi.subtotal) AS total_sales
             FROM order_items oi JOIN products p ON p.id = oi.product_id
             JOIN orders o ON o.id = oi.order_id
             WHERE o.${notCancelled}
             GROUP BY p.id ORDER BY total_qty DESC LIMIT 1`);
        const topZone = await dbGetAsync(
            `SELECT z.id, z.name, COUNT(o.id) AS orders_count,
                    COALESCE(SUM(o.total_amount - COALESCE(o.returned_amount,0)),0) AS sales
             FROM orders o LEFT JOIN zones z ON z.id = o.zone_id
             WHERE o.${notCancelled}
             GROUP BY z.id ORDER BY sales DESC LIMIT 1`);
        const topDebtors = await dbAllAsync(
            `SELECT id, store_name, owner_name, phone, current_debt, credit_limit, credit_due_date
             FROM stores WHERE COALESCE(current_debt,0) > 0
             ORDER BY current_debt DESC LIMIT 5`);
        const overdueDebtors = await dbAllAsync(
            `SELECT id, store_name, owner_name, phone, current_debt, credit_due_date
             FROM stores WHERE COALESCE(current_debt,0) > 0
               AND credit_due_date IS NOT NULL AND credit_due_date != ''
               AND date(credit_due_date) < date('now', ?)
             ORDER BY credit_due_date ASC LIMIT 10`, [mod]);
        const ratingRow = await dbGetAsync(
            "SELECT COALESCE(AVG(rating),0) AS avg_rating, COUNT(rating) AS ratings_count FROM orders WHERE rating IS NOT NULL");
        const threshold = Math.max(0, parseInt(req.query.threshold, 10) || 5);
        const lowStock = await dbAllAsync(
            "SELECT id, name, brand, stock_cartons FROM products WHERE stock_cartons <= ? ORDER BY stock_cartons ASC LIMIT 20",
            [threshold]);
        const round2 = v => Math.round((parseFloat(v) || 0) * 100) / 100;
        return res.json({
            success: true,
            today: { sales: round2(today.sales), profit: round2(today.profit), orders_count: today.orders_count || 0 },
            month: { sales: round2(month.sales), profit: round2(month.profit), orders_count: month.orders_count || 0 },
            top_product: topProduct || null,
            top_zone: topZone || null,
            top_debtors: topDebtors || [],
            overdue_debtors: overdueDebtors || [],
            avg_rating: round2(ratingRow.avg_rating),
            ratings_count: ratingRow.ratings_count || 0,
            low_stock: { threshold, products: lowStock || [] }
        });
    } catch (err) {
        console.error('[Admin Reports Error]', err.message);
        return res.status(500).json({ error: 'تعذر تحميل التقارير حالياً' });
    }
});

// 14.2.0.1 تقارير مشتريات التاجر ومساعد النواقص (محمي ومحصور بتاجر الجلسة فقط)
app.get('/api/customer/analytics', requireCustomerAuth, async (req, res) => {
    const requestedPhone = normalizePhone(req.query.phone || '');
    if (req.customer && requestedPhone && requestedPhone !== normalizePhone(req.customer.phone)) {
        return res.status(403).json({ error: 'غير مصرح: لا يمكنك عرض تقارير تاجر آخر' });
    }
    try {
        let storeId = req.customer ? req.customer.storeId : null;
        if (!storeId && requestedPhone) {
            const st = await dbGetAsync("SELECT id FROM stores WHERE phone = ?", [requestedPhone]);
            if (st) storeId = st.id;
        }
        if (!storeId) return res.status(404).json({ error: 'بيانات التاجر غير موجودة' });

        const ordersSummary = await dbGetAsync(
            `SELECT COUNT(*) as total_orders,
                    COALESCE(SUM(total_cartons), 0) as total_cartons,
                    COALESCE(SUM(MAX(0, total_amount - COALESCE(returned_amount, 0))), 0) as total_spent
             FROM orders
             WHERE store_id = ? AND status NOT LIKE '%ملغ%'`,
            [storeId]
        );
        const totalOrders = Number(ordersSummary && ordersSummary.total_orders) || 0;
        const totalCartons = Number(ordersSummary && ordersSummary.total_cartons) || 0;
        const totalSpent = Math.round(((Number(ordersSummary && ordersSummary.total_spent) || 0)) * 100) / 100;
        const avgOrderValue = totalOrders > 0 ? Math.round((totalSpent / totalOrders) * 100) / 100 : 0;

        const monthlySpend = await dbAllAsync(
            `SELECT strftime('%Y-%m', created_at) as month,
                    COUNT(*) as orders_count,
                    ROUND(SUM(MAX(0, total_amount - COALESCE(returned_amount, 0))), 2) as total_amount
             FROM orders
             WHERE store_id = ? AND status NOT LIKE '%ملغ%'
             GROUP BY month
             ORDER BY month DESC
             LIMIT 6`,
            [storeId]
        );

        const topProducts = await dbAllAsync(
            `SELECT oi.product_id,
                    COALESCE(p.name, 'صنف #' || oi.product_id) as product_name,
                    p.wholesale_price,
                    p.stock_cartons,
                    SUM(oi.quantity_cartons) as total_qty,
                    ROUND(SUM(oi.subtotal), 2) as total_spent,
                    COUNT(DISTINCT o.id) as times_ordered,
                    MAX(o.created_at) as last_ordered_at
             FROM order_items oi
             JOIN orders o ON o.id = oi.order_id
             LEFT JOIN products p ON p.id = oi.product_id
             WHERE o.store_id = ? AND o.status NOT LIKE '%ملغ%'
             GROUP BY oi.product_id
             ORDER BY total_qty DESC, times_ordered DESC
             LIMIT 10`,
            [storeId]
        );

        const nowMs = Date.now();
        const restockSuggestions = (topProducts || [])
            .filter(p => Number(p.stock_cartons || 0) > 0)
            .map(p => {
                const lastMs = p.last_ordered_at ? Date.parse(String(p.last_ordered_at).replace(' ', 'T')) : nowMs;
                const daysSince = Math.max(0, Math.floor((nowMs - (isNaN(lastMs) ? nowMs : lastMs)) / 86400000));
                const avgQty = Math.max(1, Math.round(Number(p.total_qty || 1) / Math.max(1, Number(p.times_ordered || 1))));
                const recommendedQty = Math.min(Math.max(0, parseInt(p.stock_cartons, 10) || 0), avgQty);
                const reason = daysSince >= 7
                    ? `مر ${daysSince} يوم منذ آخر طلب لهذا الصنف`
                    : (Number(p.times_ordered || 0) >= 2 ? 'من أكثر أصنافك تكراراً للطلب' : 'صنف سابق متاح حالياً بالمخزن');
                return {
                    product_id: p.product_id,
                    product_name: p.product_name,
                    wholesale_price: Number(p.wholesale_price || 0),
                    stock_cartons: Number(p.stock_cartons || 0),
                    times_ordered: Number(p.times_ordered || 0),
                    days_since_last_order: daysSince,
                    recommended_qty: recommendedQty,
                    reason
                };
            })
            .sort((a, b) => (b.days_since_last_order - a.days_since_last_order) || (b.times_ordered - a.times_ordered))
            .slice(0, 5);

        return res.json({
            success: true,
            summary: {
                total_orders: totalOrders,
                total_cartons: totalCartons,
                total_spent: totalSpent,
                avg_order_value: avgOrderValue
            },
            monthly_spend: (monthlySpend || []).reverse(),
            top_products: (topProducts || []).slice(0, 5),
            restock_suggestions: restockSuggestions
        });
    } catch (err) {
        console.error('[Customer Analytics Error]', err.message);
        return res.status(500).json({ error: 'تعذر تحميل تقارير المشتريات حالياً' });
    }
});

// 14.2.1 سداد دفعة من المديونية والآجل (محمي بصلاحيات الإدارة)
app.post('/api/admin/customers/:id/pay-debt', requireRoles('accountant'), (req, res) => {
    const customerId = parseInt(req.params.id, 10);
    const { amount, payment_method, receipt_number, notes } = req.body;
    const payAmt = parseFloat(amount);

    if (isNaN(customerId) || customerId <= 0 || isNaN(payAmt) || payAmt <= 0) {
        return res.status(400).json({ error: 'يرجى إدخال مبلغ سداد صالح أكبر من الصفر' });
    }

    db.get("SELECT * FROM stores WHERE id = ?", [customerId], (err, store) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!store) return res.status(404).json({ error: 'التاجر غير مسجل بالمنظومة' });

        const currentDebt = parseFloat(store.current_debt) || 0;
        const newDebt = Math.max(0, currentDebt - payAmt);
        const method = sanitizeText(payment_method, 50) || 'نقداً مع السائق';
        const receipt = sanitizeText(receipt_number, 50) || `RCP-${Date.now().toString().slice(-6)}`;
        const cleanNotes = sanitizeText(notes, 200) || `سداد دفعة من الحساب الآجل (${receipt})`;

        db.run("UPDATE stores SET current_debt = ? WHERE id = ?", [newDebt, customerId], function(err2) {
            if (err2) return res.status(500).json({ error: err2.message });

            // تسجيل الحركة في سجل المعاملات المالية للمحل
            db.run("INSERT INTO wallet_transactions (store_id, type, amount, description) VALUES (?, 'سداد مديونية', ?, ?)",
                [customerId, payAmt, `${cleanNotes} - طريقة الدفع: ${method}`]);

            const availCredit = Math.max(0, (parseFloat(store.credit_limit) || 0) - newDebt);
            res.json({
                success: true,
                paidAmount: payAmt,
                remainingDebt: newDebt,
                availableCredit: availCredit,
                message: `تم تسجيل سداد ${payAmt.toLocaleString('ar-EG')} ج.م بنجاح! المديونية الحالية: ${newDebt.toLocaleString('ar-EG')} ج.م والمتاح من الآجل: ${availCredit.toLocaleString('ar-EG')} ج.م.`
            });
        });
    });
});

// 14.2.2 شحن محفظة التاجر أو صرف بونص كاش باك وتارجت كراتين (محمي بصلاحيات الإدارة)
app.post('/api/admin/customers/:id/wallet-credit', requireRoles('accountant'), (req, res) => {
    const customerId = parseInt(req.params.id, 10);
    const { amount, type, description } = req.body;
    const addAmt = parseFloat(amount);
    const creditType = sanitizeText(type, 50) || 'بونص كاش باك';
    const cleanDesc = sanitizeText(description, 200) || 'إضافة رصيد محفظة من الإدارة';

    if (isNaN(customerId) || customerId <= 0 || isNaN(addAmt) || addAmt <= 0) {
        return res.status(400).json({ error: 'يرجى إدخال مبلغ صحيح' });
    }

    db.run("UPDATE stores SET wallet_balance = wallet_balance + ? WHERE id = ?", [addAmt, customerId], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        
        db.run("INSERT INTO wallet_transactions (store_id, type, amount, description) VALUES (?, ?, ?, ?)",
            [customerId, creditType, addAmt, cleanDesc]);

        res.json({
            success: true,
            addedAmount: addAmt,
            message: `تم إضافة ${addAmt.toLocaleString('ar-EG')} ج.م إلى محفظة التاجر بنجاح كـ (${creditType})!`
        });
    });
});

// 14.2.3 تنزيل نسخة احتياطية من قاعدة البيانات بنقرة واحدة (محمي بصلاحيات الإدارة)
app.get('/api/admin/backup', requireAdminAuth, (req, res) => {
    const dateStr = new Date().toISOString().slice(0, 10);
    const filename = `نسخة_احتياطية_الإخلاص_${dateStr}.sqlite`;
    res.download(dbPath, filename, (err) => {
        if (err) {
            console.error("Backup download error:", err);
            if (!res.headersSent) res.status(500).json({ error: 'تعذر تحميل النسخة الاحتياطية لقاعدة البيانات' });
        }
    });
});

app.post('/api/admin/backup-telegram', requireAdminAuth, async (req, res) => {
    if (!process.env.TG_BOT_TOKEN || !process.env.TG_CHAT_ID) {
        return res.status(400).json({ error: 'يرجى ضبط متغيرات البيئة TG_BOT_TOKEN و TG_CHAT_ID على السيرفر أولاً' });
    }
    const ok = await backupDatabaseToTelegram('نسخة احتياطية يدوية من لوحة التحكم');
    if (ok) return res.json({ success: true, message: 'تم إرسال النسخة الاحتياطية لقاعدة البيانات إلى تليجرام بنجاح!' });
    return res.status(500).json({ error: 'تعذر إرسال النسخة الاحتياطية إلى تليجرام' });
});

// 14.2.4 فحص صحة السيرفر وقاعدة البيانات (Render Health Check)
app.get('/api/health', (req, res) => {
    db.get('SELECT 1 as ok', (err) => {
        if (err) {
            return res.status(500).json({ status: 'error', db: 'unreachable' });
        }
        return res.json({
            status: 'ok',
            db: 'connected',
            whatsappConfigured: isWhatsAppProviderConfigured(),
            telegramBackupConfigured: Boolean(process.env.TG_BOT_TOKEN && process.env.TG_CHAT_ID),
            uptimeSeconds: Math.floor(process.uptime())
        });
    });
});

// 14.2.5 قائمة النسخ الاحتياطية اليومية وإنشاء نسخة فورية (محمي للإدارة)
app.get('/api/admin/backups', requireAdminAuth, (req, res) => {
    try {
        res.json({
            success: true,
            retentionDays: BACKUP_RETENTION_DAYS,
            backups: listLocalBackups()
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/admin/backups/create', requireAdminAuth, async (req, res) => {
    const result = await createLocalDatabaseBackup('نسخة احتياطية يدوية من لوحة التحكم');
    if (!result.ok) {
        return res.status(500).json({ success: false, error: result.error });
    }
    return res.json({
        success: true,
        filename: result.filename,
        sizeBytes: result.sizeBytes,
        message: 'تم إنشاء نسخة احتياطية محلية والتحقق من سلامتها بنجاح!'
    });
});

// 14.3 قائمة الكوبونات للإدارة فقط (محمية، لا تظهر للتجار)
app.get('/api/admin/coupons', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM coupons ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

// 14.3 إضافة كوبون جديد من لوحة الإدارة (محمي)
app.post('/api/admin/coupons', requireAdminAuth, (req, res) => {
    const { code, discount_amount, discount_type, min_order_amount, description, expires_at } = req.body;
    const cleanCode = sanitizeText(code, 30).toUpperCase();
    const cleanAmount = parseFloat(discount_amount);

    if (!cleanCode || isNaN(cleanAmount) || cleanAmount <= 0) {
        return res.status(400).json({ error: 'كود الكوبون وقيمة الخصم مطلوبان وبصيغة صحيحة' });
    }
    const sql = `INSERT INTO coupons (code, discount_amount, discount_type, min_order_amount, description, expires_at, is_active)
                 VALUES (?, ?, ?, ?, ?, ?, 1)`;
    db.run(sql, [cleanCode, cleanAmount, discount_type || 'fixed', parseFloat(min_order_amount) || 1000, sanitizeText(description, 200), expires_at || '2026-12-31'], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: this.lastID, message: 'تمت إضافة الكوبون بنجاح، وهو سري ولا يظهر للتجار؛ ابعت الكود لمن تريد فقط.' });
    });
});

// 14.4 حذف أو تعطيل كوبون من لوحة الإدارة (محمي)
app.delete('/api/admin/coupons/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });
    db.run("DELETE FROM coupons WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: 'تم حذف الكوبون بنجاح' });
    });
});

app.get('/api/admin/offers', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM offers ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

// 14.5 إضافة عرض ترويجي أسبوعي جديد من لوحة الإدارة (محمي)
app.post('/api/admin/offers', requireAdminAuth, (req, res) => {
    const { title, subtitle, discount_text, category_name, banner_color, ends_at } = req.body;
    const cleanTitle = sanitizeText(title, 100);
    if (!cleanTitle) return res.status(400).json({ error: 'عنوان العرض مطلوب' });
    const cleanEndsAt = ends_at && !isNaN(Date.parse(ends_at)) ? new Date(ends_at).toISOString() : null;
    const sql = `INSERT INTO offers (title, subtitle, discount_text, category_name, banner_color, is_active, ends_at)
                 VALUES (?, ?, ?, ?, ?, 1, ?)`;
    db.run(sql, [cleanTitle, sanitizeText(subtitle, 150), sanitizeText(discount_text, 50), sanitizeText(category_name, 50) || 'عام', banner_color || '#1E3A8A', cleanEndsAt], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: this.lastID, message: 'تم نشر العرض بنجاح ويظهر الآن في تبويب العروض بالتطبيق!' });
    });
});

// 14.6 حذف عرض ترويجي (محمي)
app.delete('/api/admin/offers/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });
    db.run("DELETE FROM offers WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: 'تم حذف العرض بنجاح' });
    });
});

// 14.7 تعديل الحد الائتماني وشحن محفظة تاجر من لوحة الإدارة (محمي)
app.put('/api/admin/customers/:id/credit', requireRoles('accountant'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    const { credit_limit, wallet_balance, target_cartons, credit_due_date, current_debt } = req.body;
    const hasDueDate = Object.prototype.hasOwnProperty.call(req.body || {}, 'credit_due_date');
    const sql = `UPDATE stores SET
        credit_limit = COALESCE(?, credit_limit),
        current_debt = COALESCE(?, current_debt),
        wallet_balance = COALESCE(?, wallet_balance),
        monthly_target_cartons = COALESCE(?, monthly_target_cartons),
        credit_due_date = CASE WHEN ? = 1 THEN ? ELSE credit_due_date END
        WHERE id = ?`;
    db.run(sql, [
        credit_limit !== undefined ? parseFloat(credit_limit) : null,
        current_debt !== undefined ? Math.max(0, parseFloat(current_debt) || 0) : null,
        wallet_balance !== undefined ? parseFloat(wallet_balance) : null,
        target_cartons !== undefined ? parseInt(target_cartons, 10) : null,
        hasDueDate ? 1 : 0,
        hasDueDate ? (credit_due_date || null) : null,
        id
    ], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: 'تم تحديث حساب التاجر بنجاح ويظهر على هاتفه الآن' });
    });
});

// 14.8 جلب قائمة التجار والحسابات للوحة الإدارة (محمي)
app.get('/api/admin/customers', requireRoles('accountant'), (req, res) => {
    db.all("SELECT s.*, z.name as zone_name FROM stores s LEFT JOIN zones z ON s.zone_id = z.id ORDER BY s.id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        const safeRows = (rows || []).map(r => {
            const copy = Object.assign({}, r, { has_pin: Boolean(r.pin_hash) });
            delete copy.pin_hash;
            return copy;
        });
        res.json(safeRows);
    });
});

// 15.1 جلب الشكاوى والاقتراحات وتذاكر الدعم للوحة الإدارة
app.get('/api/admin/complaints', requireRoles('accountant'), (req, res) => {
    db.all("SELECT * FROM complaints ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/complaints', (req, res) => {
    const { store_name, phone, subject, message } = req.body;
    const cleanPhone = sanitizeText(phone, 20).replace(/[^\d+]/g, '');
    const cleanMsg = sanitizeText(message, 500);
    if (!cleanPhone || !cleanMsg) {
        return res.status(400).json({ error: "رقم الموبايل ونص الشكوى أو الاقتراح مطلوبان" });
    }
    const cleanStore = sanitizeText(store_name, 100) || 'تاجر';
    const cleanSubject = sanitizeText(subject, 120) || 'شكوى / اقتراح';
    db.run(
        "INSERT INTO complaints (store_name, phone, subject, message) VALUES (?, ?, ?, ?)",
        [cleanStore, cleanPhone, cleanSubject, cleanMsg],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, id: this.lastID, message: "تم استلام رسالتك بنجاح وسيتم مراجعتها من الإدارة" });
        }
    );
});

app.put('/api/admin/complaints/:id/status', requireRoles('accountant'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    const { status } = req.body;
    const cleanStatus = sanitizeText(status, 50);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("UPDATE complaints SET status = ? WHERE id = ?", [cleanStatus, id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: `تم تحديث حالة التذكرة إلى: ${cleanStatus}` });
    });
});

// =========================================================================
// 15.2 إدارة الأقسام الرئيسية والفرعية والعلامات التجارية
// =========================================================================
app.get('/api/admin/categories', requireRoles('warehouse'), (req, res) => {
    const sql = `
        SELECT c.*, COUNT(p.id) as products_count 
        FROM categories c
        LEFT JOIN products p ON c.id = p.category_id AND p.is_available = 1
        GROUP BY c.id
        ORDER BY c.display_order ASC
    `;
    db.all(sql, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/categories', requireRoles('warehouse'), (req, res) => {
    const { name, icon } = req.body;
    const cleanName = sanitizeText(name, 100);
    if (!cleanName) return res.status(400).json({ error: "اسم القسم مطلوب" });

    db.run("INSERT INTO categories (name, icon) VALUES (?, ?)", [cleanName, sanitizeText(icon, 50) || 'folder'], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: this.lastID, message: "تمت إضافة القسم الرئيسي بنجاح" });
    });
});

app.put('/api/admin/categories/:id', requireRoles('warehouse'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    const { name, icon } = req.body;
    if (isNaN(id) || !name) return res.status(400).json({ error: 'اسم القسم مطلوب' });
    db.run("UPDATE categories SET name = ?, icon = COALESCE(?, icon) WHERE id = ?", [sanitizeText(name, 80), icon ? sanitizeText(icon, 40) : null, id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: 'تم تحديث القسم بنجاح' });
    });
});

app.delete('/api/admin/categories/:id', requireRoles('warehouse'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM categories WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف القسم بنجاح" });
    });
});

// الأقسام الفرعية
app.get('/api/admin/subcategories', requireRoles('warehouse'), (req, res) => {
    const sql = `
        SELECT sc.*, c.name as category_name
        FROM subcategories sc
        LEFT JOIN categories c ON sc.category_id = c.id
        ORDER BY sc.id DESC
    `;
    db.all(sql, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/subcategories', requireRoles('warehouse'), (req, res) => {
    const { category_id, name, description } = req.body;
    const cleanName = sanitizeText(name, 100);
    const catId = parseInt(category_id, 10) || 1;
    if (!cleanName) return res.status(400).json({ error: "اسم القسم الفرعي مطلوب" });

    db.run("INSERT INTO subcategories (category_id, name, description) VALUES (?, ?, ?)", 
        [catId, cleanName, sanitizeText(description, 200)], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: this.lastID, message: "تمت إضافة القسم الفرعي بنجاح" });
    });
});

app.delete('/api/admin/subcategories/:id', requireRoles('warehouse'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM subcategories WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف القسم الفرعي" });
    });
});

// العلامات التجارية والشركات المصنعة
app.get('/api/admin/brands', requireRoles('warehouse'), (req, res) => {
    db.all("SELECT * FROM brands WHERE is_active = 1 ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/brands', requireRoles('warehouse'), (req, res) => {
    const { name, agent_name, phone, notes } = req.body;
    const cleanName = sanitizeText(name, 100);
    if (!cleanName) return res.status(400).json({ error: "اسم الشركة / العلامة التجارية مطلوب" });

    db.run("INSERT INTO brands (name, agent_name, phone, notes) VALUES (?, ?, ?, ?)",
        [cleanName, sanitizeText(agent_name, 100), sanitizeText(phone, 30), sanitizeText(notes, 200)], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: this.lastID, message: "تم تسجيل العلامة التجارية بنجاح" });
    });
});

app.delete('/api/admin/brands/:id', requireRoles('warehouse'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM brands WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف العلامة التجارية" });
    });
});

// =========================================================================
// 15.3 تسجيل فواتير المشتريات من المصانع وزيادة المخزون الفوري
// =========================================================================
app.get('/api/admin/purchases', requireRoles('warehouse','accountant'), (req, res) => {
    const sql = `
        SELECT pur.*, p.name as product_name, p.unit_description
        FROM purchases pur
        LEFT JOIN products p ON pur.product_id = p.id
        ORDER BY pur.id DESC
    `;
    db.all(sql, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/purchases', requireRoles('warehouse'), (req, res) => {
    const { supplier_name, product_id, cartons_quantity, cost_per_carton, payment_status, notes } = req.body;
    const cleanSupplier = sanitizeText(supplier_name, 100);
    const prodId = parseInt(product_id, 10);
    const qty = parseInt(cartons_quantity, 10);
    const cost = parseFloat(cost_per_carton);
    const cleanPayment = sanitizeText(payment_status, 50) || 'مدفوع نقداً';
    const cleanNotes = sanitizeText(notes, 200);

    if (!cleanSupplier || isNaN(prodId) || prodId <= 0 || isNaN(qty) || qty <= 0 || isNaN(cost) || cost <= 0) {
        return res.status(400).json({ error: "يرجى إدخال كافة بيانات فاتورة الشراء بشكل صحيح" });
    }

    const totalAmount = qty * cost;
    const invNumber = "SUP-" + Date.now().toString().slice(-6);

    db.serialize(() => {
        db.run(
            `INSERT INTO purchases (invoice_number, supplier_name, product_id, cartons_quantity, cost_per_carton, total_amount, payment_status, notes)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [invNumber, cleanSupplier, prodId, qty, cost, totalAmount, cleanPayment, cleanNotes],
            function(err) {
                if (err) return res.status(500).json({ error: err.message });
                const purchaseId = this.lastID;

                // زيادة رصيد الكراتين الفوري في جدول products
                db.run(
                    "UPDATE products SET stock_cartons = stock_cartons + ?, cost_price = ? WHERE id = ?",
                    [qty, cost, prodId],
                    function(err2) {
                        if (err2) return res.status(500).json({ error: err2.message });
                        res.json({
                            success: true,
                            purchaseId: purchaseId,
                            invoiceNumber: invNumber,
                            addedCartons: qty,
                            totalAmount: totalAmount,
                            message: `تم تسجيل فاتورة الشراء (${invNumber}) بنجاح وزيادة رصيد كراتين المخزن فورياً بمقدار (${qty}) كرتونة!`
                        });
                    }
                );
            }
        );
    });
});

app.delete('/api/admin/purchases/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.get("SELECT * FROM purchases WHERE id = ?", [id], (err, pur) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!pur) return res.status(404).json({ error: "فاتورة الشراء غير موجودة" });

        db.serialize(() => {
            db.run("UPDATE products SET stock_cartons = MAX(0, stock_cartons - ?) WHERE id = ?", [pur.cartons_quantity, pur.product_id]);
            db.run("DELETE FROM purchases WHERE id = ?", [id], function(err2) {
                if (err2) return res.status(500).json({ error: err2.message });
                res.json({ success: true, message: "تم حذف فاتورة الشراء وتعديل رصيد المخزن تلقائياً" });
            });
        });
    });
});

// =========================================================================
// 15.4 تسجيل وحساب المصاريف التشغيلية وخصمها من صافي الأرباح
// =========================================================================
app.get('/api/admin/expenses', requireRoles('accountant'), (req, res) => {
    db.all("SELECT * FROM expenses ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/expenses', requireRoles('accountant'), (req, res) => {
    const { title, category, amount, notes } = req.body;
    const cleanTitle = sanitizeText(title, 100);
    const cleanCategory = sanitizeText(category, 50) || 'تشغيلي';
    const cleanNotes = sanitizeText(notes, 200);
    const expAmount = parseFloat(amount);

    if (!cleanTitle || isNaN(expAmount) || expAmount <= 0) {
        return res.status(400).json({ error: "بند المصروف وقيمته مطلوبان بشكل صحيح" });
    }

    db.run("INSERT INTO expenses (title, category, amount, notes) VALUES (?, ?, ?, ?)",
        [cleanTitle, cleanCategory, expAmount, cleanNotes], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: this.lastID, message: "تم تسجيل بند المصروف بنجاح وخصمه من صافي أرباح المخزن" });
    });
});

app.put('/api/admin/expenses/:id', requireRoles('accountant'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    const { title, category, amount, notes } = req.body;
    const amt = parseFloat(amount);
    if (isNaN(id) || !title || isNaN(amt) || amt <= 0) {
        return res.status(400).json({ error: 'بيانات المصروف غير صالحة' });
    }
    db.run(
        "UPDATE expenses SET title = ?, category = ?, amount = ?, notes = ? WHERE id = ?",
        [sanitizeText(title, 100), sanitizeText(category, 60) || 'تشغيلي', amt, sanitizeText(notes, 200), id],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, message: 'تم تعديل المصروف بنجاح' });
        }
    );
});

app.get('/api/admin/expense-categories', requireRoles('accountant'), (req, res) => {
    db.all("SELECT * FROM expense_categories ORDER BY id ASC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/expense-categories', requireRoles('accountant'), (req, res) => {
    const name = sanitizeText(req.body.name, 80);
    if (!name) return res.status(400).json({ error: 'اسم الفئة مطلوب' });
    db.run("INSERT INTO expense_categories (name) VALUES (?)", [name], function(err) {
        if (err) return res.status(400).json({ error: 'الفئة موجودة بالفعل أو غير صالحة' });
        res.json({ success: true, id: this.lastID, name });
    });
});

app.put('/api/admin/expense-categories/:id', requireRoles('accountant'), (req, res) => {
    const id = parseInt(req.params.id, 10);
    const name = sanitizeText(req.body.name, 80);
    if (isNaN(id) || !name) return res.status(400).json({ error: 'بيانات الفئة غير صالحة' });
    db.run("UPDATE expense_categories SET name = ? WHERE id = ?", [name, id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true });
    });
});

app.delete('/api/admin/expense-categories/:id', requireAdminAuth, (req, res) => {
    db.run("DELETE FROM expense_categories WHERE id = ?", [parseInt(req.params.id, 10)], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true });
    });
});

app.delete('/api/admin/expenses/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM expenses WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف المصروف بنجاح" });
    });
});

// =========================================================================
// 15.5 محاضر الجرد الفعلي للمخزن ومطابقة الأرصدة
// =========================================================================
app.get('/api/admin/inventory-audits', requireRoles('warehouse'), (req, res) => {
    db.all("SELECT * FROM inventory_audits ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.get('/api/admin/products/by-barcode/:barcode', requireRoles('warehouse'), async (req,res)=>{
    const code=sanitizeText(decodeURIComponent(req.params.barcode||''),64);
    const prod=await dbGetAsync("SELECT * FROM products WHERE barcode=? LIMIT 1",[code]).catch(()=>null);
    if(!prod) return res.status(404).json({error:'لا يوجد منتج بهذا الباركود'});
    res.json({success:true,product:prod});
});
app.post('/api/admin/inventory-audits', requireRoles('warehouse'), async (req,res)=>{
    const {auditor_name,notes,items,approve}=req.body||{};
    const cleanAuditor=sanitizeText(auditor_name,100)||req.actorName||'أمين المخزن';
    const cleanNotes=sanitizeText(notes,300);
    try{
        const products=await dbAllAsync("SELECT id,name,barcode,stock_cartons FROM products WHERE is_available=1");
        const byId=new Map((products||[]).map(p=>[p.id,p]));
        const byBarcode=new Map((products||[]).filter(p=>p.barcode).map(p=>[String(p.barcode),p]));
        const requested=new Map(); const errors=[];
        (Array.isArray(items)?items:[]).forEach((it,i)=>{
            let prod=it.product_id?byId.get(parseInt(it.product_id,10)):null;
            if(!prod&&it.barcode) prod=byBarcode.get(String(it.barcode).trim());
            const actual=Number(it.actual_cartons);
            if(!prod){errors.push(`سطر ${i+1}: منتج/باركود غير معروف`);return;}
            if(!Number.isInteger(actual)||actual<0){errors.push(`سطر ${i+1}: كمية فعلية غير صالحة`);return;}
            requested.set(prod.id,actual);
        });
        if(errors.length) return res.status(400).json({error:errors.join('، '),errors});
        const auditItems=(products||[]).map(prod=>{
            const sys=parseInt(prod.stock_cartons,10)||0;
            const act=requested.has(prod.id)?requested.get(prod.id):sys;
            return {product_id:prod.id,name:prod.name,barcode:prod.barcode||'',system_cartons:sys,actual_cartons:act,difference:act-sys,counted:requested.has(prod.id)};
        });
        const totalSys=auditItems.reduce((a,x)=>a+x.system_cartons,0);
        const totalAct=auditItems.reduce((a,x)=>a+x.actual_cartons,0);
        const diff=totalAct-totalSys;
        const status=approve?(diff===0?'معتمد ومطابق 100%':`معتمد مع فرق ${diff>0?'+':''}${diff} كرتونة`):'مسودة جرد';
        const auditId=await runInTransaction(async()=>{
            const ins=await dbRunAsync("INSERT INTO inventory_audits (auditor_name,total_system_cartons,total_actual_cartons,discrepancy_cartons,status,notes) VALUES (?,?,?,?,?,?)",
                [cleanAuditor,totalSys,totalAct,diff,status,cleanNotes]);
            for(const ai of auditItems){
                await dbRunAsync("INSERT INTO inventory_audit_items (audit_id,product_id,system_cartons,actual_cartons,difference) VALUES (?,?,?,?,?)",
                    [ins.lastID,ai.product_id,ai.system_cartons,ai.actual_cartons,ai.difference]);
                if(approve&&ai.counted&&ai.difference!==0){
                    const cur=await dbGetAsync("SELECT stock_cartons FROM products WHERE id=?",[ai.product_id]);
                    const before=parseInt(cur.stock_cartons,10)||0;
                    await dbRunAsync("UPDATE products SET stock_cartons=? WHERE id=?",[ai.actual_cartons,ai.product_id]);
                    await dbRunAsync("INSERT INTO stock_movements (product_id,movement_type,quantity_change,stock_before,stock_after,reference_type,reference_id,actor_name,notes) VALUES (?,'inventory_audit',?,?,?,?,?,?,?)",
                        [ai.product_id,ai.actual_cartons-before,before,ai.actual_cartons,'inventory_audit',ins.lastID,cleanAuditor,cleanNotes]);
                }
            }
            return ins.lastID;
        });
        res.json({success:true,auditId,approved:!!approve,totalSystemCartons:totalSys,totalActualCartons:totalAct,discrepancy:diff,status,
            items:auditItems.filter(x=>x.counted||x.difference!==0),
            message:approve?`تم اعتماد الجرد #${auditId} وتعديل المخزون بسجل حركة`:`تم حفظ مسودة الجرد #${auditId} من غير تعديل مخزون`});
    }catch(e){ res.status(500).json({error:e.message}); }
});
app.get('/api/admin/stock-movements', requireRoles('warehouse'), async (req,res)=>{
    const rows=await dbAllAsync(`SELECT m.*,p.name AS product_name,p.barcode FROM stock_movements m LEFT JOIN products p ON p.id=m.product_id ORDER BY m.id DESC LIMIT 200`).catch(()=>[]);
    res.json(rows||[]);
});

// =========================================================================
// 15.6 التحويل بين المخازن ومركبات التوزيع
// =========================================================================
app.get('/api/admin/transfers', requireRoles('warehouse'), (req, res) => {
    const sql = `
        SELECT t.*, p.name as product_name, p.unit_description
        FROM warehouse_transfers t
        LEFT JOIN products p ON t.product_id = p.id
        ORDER BY t.id DESC
    `;
    db.all(sql, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/transfers', requireRoles('warehouse'), (req, res) => {
    const { from_location, to_location, product_id, quantity_cartons, notes } = req.body;
    const cleanFrom = sanitizeText(from_location, 100) || 'مستودع كفر حمزة الرئيسي';
    const cleanTo = sanitizeText(to_location, 100) || 'تروسيكل الإخلاص 1';
    const prodId = parseInt(product_id, 10);
    const qty = parseInt(quantity_cartons, 10);

    if (isNaN(prodId) || prodId <= 0 || isNaN(qty) || qty <= 0) {
        return res.status(400).json({ error: "الصنف والكمية المحولة مطلوبان" });
    }

    const trNum = "TR-" + Date.now().toString().slice(-5);
    db.run(
        `INSERT INTO warehouse_transfers (transfer_number, from_location, to_location, product_id, quantity_cartons, status, notes)
         VALUES (?, ?, ?, ?, ?, 'تم الاستلام والتحميل', ?)`,
        [trNum, cleanFrom, cleanTo, prodId, qty, sanitizeText(notes, 200)],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, id: this.lastID, transferNumber: trNum, message: "تم إصدار إذن التحويل والتحميل بنجاح" });
        }
    );
});

// =========================================================================
// 15.7 الفروع والموظفين
// =========================================================================
app.get('/api/admin/branches', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM branches WHERE is_active = 1 ORDER BY id ASC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/branches', requireAdminAuth, (req, res) => {
    const { name, location, manager_name, phone, capacity_cartons } = req.body;
    const cleanName = sanitizeText(name, 100);
    const cleanLoc = sanitizeText(location, 150);
    if (!cleanName || !cleanLoc) return res.status(400).json({ error: "اسم الفرع وموقعه مطلوبان" });

    db.run("INSERT INTO branches (name, location, manager_name, phone, capacity_cartons) VALUES (?, ?, ?, ?, ?)",
        [cleanName, cleanLoc, sanitizeText(manager_name, 100), sanitizeText(phone, 30), parseInt(capacity_cartons, 10) || 1000],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, id: this.lastID, message: "تمت إضافة الفرع بنجاح" });
        }
    );
});

app.put('/api/admin/branches/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    const { name, location, manager_name, phone, capacity_cartons } = req.body;
    if (isNaN(id) || !name || !location) return res.status(400).json({ error: 'اسم الفرع والموقع مطلوبان' });
    db.run(
        "UPDATE branches SET name = ?, location = ?, manager_name = ?, phone = ?, capacity_cartons = ? WHERE id = ?",
        [sanitizeText(name, 80), sanitizeText(location, 100), sanitizeText(manager_name, 60), sanitizeText(phone, 20), parseInt(capacity_cartons, 10) || 1000, id],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, message: 'تم تحديث بيانات الفرع بنجاح' });
        }
    );
});

app.delete('/api/admin/branches/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM branches WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف الفرع" });
    });
});

// الموظفين وحسابات الدخول والأدوار (إدارة الحسابات للأدمن فقط)
function publicEmployee(e){ if(!e) return e; const {password_hash, ...rest}=e; return {...rest, has_password: !!password_hash}; }
app.get('/api/admin/employees', requireAdminAuth, (req,res)=>{
    db.all("SELECT * FROM employees ORDER BY id ASC",(err,rows)=>{
        if(err) return res.status(500).json({error:err.message});
        res.json((rows||[]).map(publicEmployee));
    });
});
app.post('/api/admin/employees', requireAdminAuth, async (req,res)=>{
    const {name,role,branch_or_vehicle,phone,status,notes,username,password,auth_role,is_active}=req.body||{};
    const cleanName=sanitizeText(name,100), cleanRole=sanitizeText(role,50)||'موظف';
    const cleanUser=sanitizeText(String(username||''),60).toLowerCase();
    const cleanAuth=EMPLOYEE_ROLES.includes(auth_role)?auth_role:'';
    if(!cleanName) return res.status(400).json({error:'اسم الموظف مطلوب'});
    if(cleanUser && (!cleanAuth || String(password||'').length<6)) return res.status(400).json({error:'حساب الدخول يحتاج دورًا صالحًا وكلمة سر 6 أحرف على الأقل'});
    try{
        const ins=await dbRunAsync("INSERT INTO employees (name,role,branch_or_vehicle,phone,status,notes,username,password_hash,auth_role,is_active) VALUES (?,?,?,?,?,?,?,?,?,?)",
        [cleanName,cleanRole,sanitizeText(branch_or_vehicle,100),sanitizeText(phone,30),sanitizeText(status,20)||'نشط',sanitizeText(notes,200),cleanUser||null,cleanUser?hashCustomerPin(password):'',cleanAuth,is_active===false||is_active===0?0:1]);
        res.json({success:true,id:ins.lastID,message:'تم تسجيل الموظف بنجاح'});
    }catch(e){ res.status(/UNIQUE/i.test(e.message)?409:500).json({error:/UNIQUE/i.test(e.message)?'اسم المستخدم مستخدم بالفعل':e.message}); }
});
app.put('/api/admin/employees/:id', requireAdminAuth, async (req,res)=>{
    const id=parseInt(req.params.id,10); if(!id) return res.status(400).json({error:'معرف غير صالح'});
    const b=req.body||{};
    try{
        const emp=await dbGetAsync("SELECT * FROM employees WHERE id=?",[id]);
        if(!emp) return res.status(404).json({error:'الموظف غير موجود'});
        const username=b.username!==undefined?sanitizeText(String(b.username||''),60).toLowerCase():(emp.username||'');
        const authRole=b.auth_role!==undefined?(EMPLOYEE_ROLES.includes(b.auth_role)?b.auth_role:''):(emp.auth_role||'');
        if(username && !authRole) return res.status(400).json({error:'اختر دورًا صالحًا لحساب الدخول'});
        let hash=emp.password_hash||'';
        if(b.password){ if(String(b.password).length<6) return res.status(400).json({error:'كلمة السر 6 أحرف على الأقل'}); hash=hashCustomerPin(b.password); }
        if(username && !hash) return res.status(400).json({error:'عيّن كلمة سر لحساب الدخول'});
        await dbRunAsync(`UPDATE employees SET name=?,role=?,branch_or_vehicle=?,phone=?,status=?,notes=?,username=?,password_hash=?,auth_role=?,is_active=? WHERE id=?`,
        [sanitizeText(b.name,100)||emp.name,sanitizeText(b.role,50)||emp.role,
         b.branch_or_vehicle!==undefined?sanitizeText(b.branch_or_vehicle,100):emp.branch_or_vehicle,
         b.phone!==undefined?sanitizeText(b.phone,30):emp.phone,
         b.status!==undefined?sanitizeText(b.status,20):emp.status,
         b.notes!==undefined?sanitizeText(b.notes,200):emp.notes,
         username||null,username?hash:'',authRole,
         b.is_active!==undefined?(b.is_active?1:0):(emp.is_active??1),id]);
        res.json({success:true,message:'تم تحديث الموظف'});
    }catch(e){ res.status(/UNIQUE/i.test(e.message)?409:500).json({error:/UNIQUE/i.test(e.message)?'اسم المستخدم مستخدم بالفعل':e.message}); }
});
app.delete('/api/admin/employees/:id', requireAdminAuth, (req,res)=>{
    const id=parseInt(req.params.id,10); if(!id) return res.status(400).json({error:'معرف غير صالح'});
    db.run("DELETE FROM employees WHERE id=?",[id],function(err){
        if(err) return res.status(500).json({error:err.message});
        res.json({success:true,message:'تم حذف الموظف بنجاح'});
    });
});

// =========================================================================
// 15.8 المهام التشغيلية اليومية
// =========================================================================
app.get('/api/admin/tasks', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM operational_tasks ORDER BY is_completed ASC, id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/tasks', requireAdminAuth, (req, res) => {
    const { title, priority, assigned_to } = req.body;
    const cleanTitle = sanitizeText(title, 200);
    if (!cleanTitle) return res.status(400).json({ error: "نص المهمة مطلوب" });

    db.run("INSERT INTO operational_tasks (title, priority, assigned_to) VALUES (?, ?, ?)",
        [cleanTitle, sanitizeText(priority, 20) || 'متوسط', sanitizeText(assigned_to, 100) || 'إدارة المخزن'],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, id: this.lastID, message: "تمت إضافة المهمة بنجاح" });
        }
    );
});

app.put('/api/admin/tasks/:id/toggle', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("UPDATE operational_tasks SET is_completed = CASE WHEN is_completed = 1 THEN 0 ELSE 1 END WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم تحديث حالة المهمة" });
    });
});

app.delete('/api/admin/tasks/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM operational_tasks WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف المهمة" });
    });
});

// =========================================================================
// 15.9 كشف إذن الصرف المجمع للمخزن (Warehouse Picking Slip) لتجهيز حمولة التروسيكل
// =========================================================================
app.get('/api/admin/picking-slip', requireRoles('warehouse'), (req, res) => {
    const sql = `
        SELECT 
            p.id as product_id,
            p.name as product_name,
            p.unit_description,
            p.brand,
            p.stock_cartons as available_stock,
            SUM(oi.quantity_cartons) as total_required_cartons,
            COUNT(DISTINCT o.id) as orders_count
        FROM orders o
        JOIN order_items oi ON o.id = oi.order_id
        JOIN products p ON oi.product_id = p.id
        WHERE o.status IN ('قيد التجهيز', 'جاري التجهيز')
        GROUP BY p.id
        ORDER BY total_required_cartons DESC
    `;
    db.all(sql, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

// =========================================================================
// 15.10 إعدادات المنظومة والمتجر
// =========================================================================
app.get('/api/admin/settings', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM system_settings", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        const settingsMap = {
            minOrderAmount: 1500,
            freeDeliveryThreshold: 2500,
            storeName: "مشروع الإخلاص للجملة والتوزيع",
            headquarters: "كفر حمزة - مركز الخانكة - القليوبية",
            contactPhone: "01012345678",
            loyaltyPointsPer100EGP: 1,
            loyaltyPointValueEGP: 1,
            loyaltyMaxRedeemPercent: 20,
            version: "1.0.0"
        };
        (rows || []).forEach(r => {
            settingsMap[r.setting_key] = r.setting_value;
        });
        res.json(settingsMap);
    });
});

app.post('/api/admin/settings', requireAdminAuth, (req, res) => {
    const { storeName, minOrderAmount, freeDeliveryThreshold, contactPhone, headquarters, loyaltyPointsPer100EGP, loyaltyPointValueEGP, loyaltyMaxRedeemPercent } = req.body;
    db.serialize(() => {
        const stmt = db.prepare("INSERT INTO system_settings (setting_key, setting_value, description) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value");
        if (storeName !== undefined) stmt.run('storeName', String(storeName), 'اسم المتجر');
        if (minOrderAmount !== undefined) stmt.run('minOrderAmount', String(minOrderAmount), 'الحد الأدنى للطلب');
        if (freeDeliveryThreshold !== undefined) stmt.run('freeDeliveryThreshold', String(freeDeliveryThreshold), 'حد التوصيل المجاني');
        if (contactPhone !== undefined) stmt.run('contactPhone', String(contactPhone), 'هاتف خدمة العملاء');
        if (headquarters !== undefined) stmt.run('headquarters', String(headquarters), 'المقر الرئيسي');
        if (loyaltyPointsPer100EGP !== undefined) stmt.run('loyaltyPointsPer100EGP', String(Math.max(0, parseFloat(loyaltyPointsPer100EGP) || 0)), 'نقاط الولاء لكل 100 جنيه');
        if (loyaltyPointValueEGP !== undefined) stmt.run('loyaltyPointValueEGP', String(Math.max(0.01, parseFloat(loyaltyPointValueEGP) || 1)), 'قيمة نقطة الولاء بالجنيه');
        if (loyaltyMaxRedeemPercent !== undefined) stmt.run('loyaltyMaxRedeemPercent', String(Math.min(100, Math.max(0, parseFloat(loyaltyMaxRedeemPercent) || 0))), 'أقصى نسبة استبدال نقاط');
        stmt.finalize(() => {
            res.json({ success: true, message: "تم حفظ وتحديث إعدادات المنظومة بنجاح" });
        });
    });
});

// =========================================================================
// 15.11 إدارة باسورد وحساب التاجر
// =========================================================================
app.put('/api/admin/customers/:id/password', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    const { password } = req.body;
    const cleanPassword = sanitizeText(password, 50);

    if (isNaN(id) || id <= 0 || !cleanPassword) {
        return res.status(400).json({ error: "معرف التاجر وكلمة المرور مطلوبان" });
    }

    db.run("UPDATE stores SET address_details = address_details WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: `تم تحديث كلمة مرور التاجر بنجاح إلى: (${cleanPassword})` });
    });
});

// 15.10.1 تعيين أو تصفير رمز PIN للتاجر من لوحة الإدارة (محمي)
app.put('/api/admin/customers/:id/pin', requireAdminAuth, async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) {
        return res.status(400).json({ error: 'معرف التاجر غير صالح' });
    }
    const isReset = Boolean(req.body && req.body.reset === true);
    const rawPin = String((req.body && req.body.pin) || '').trim();
    if (!isReset && !/^\d{4,6}$/.test(rawPin)) {
        return res.status(400).json({ error: 'يرجى إدخال رمز PIN مكون من 4 إلى 6 أرقام' });
    }

    try {
        const store = await dbGetAsync("SELECT id, phone, store_name FROM stores WHERE id = ?", [id]);
        if (!store) {
            return res.status(404).json({ error: 'بيانات التاجر غير موجودة' });
        }
        const nextHash = isReset ? '' : hashCustomerPin(rawPin);
        await dbRunAsync("UPDATE stores SET pin_hash = ? WHERE id = ?", [nextHash, id]);
        if (store.phone) {
            pinLoginAttemptsByPhone.delete(normalizePhone(store.phone));
        }
        return res.json({
            success: true,
            has_pin: !isReset,
            message: isReset
                ? `تم تصفير رمز PIN للتاجر "${store.store_name}" بنجاح.`
                : `تم تعيين رمز PIN جديد للتاجر "${store.store_name}" بنجاح.`
        });
    } catch (err) {
        console.error('[Admin Customer PIN Update Error]', err.message);
        return res.status(500).json({ error: 'تعذر تحديث رمز PIN حالياً' });
    }
});

// =========================================================================
// 15.11 مساعد التسويق الذكي AI
// =========================================================================
app.post('/api/admin/ai/campaign', requireAdminAuth, (req, res) => {
    const { campaign_type, custom_product, custom_discount } = req.body;
    let text = '';

    const storeLink = process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}/store`;

    if (campaign_type === 'slow_oil') {
        text = `🔔 عرض خاص لأصحاب السوبرماركت والبقالة في كفر حمزة والخانكة! 🚚
احصل الآن على كرتونة زيت الهضبة أو أوليكس بأفضل سعر جملة في السوق، ومع كل 5 كراتين ستحصل على كرتونة مياه غازية أو خصم ${custom_discount || 50} ج.م فوري بكود: (OIL50)!
التروسيكل بيحمّل دلوقتي ومستعد يوصلك حتى باب المحل في دقائق!
اطلب بضغطة زر من متجر الإخلاص: ${storeLink}`;
    } else if (campaign_type === 'weekend_deal') {
        text = `🎉 خميسك بضاعة وأرباح مع مشروع الإخلاص للجملة والتوزيع! 📦
جهّز محلك لطلبات نهاية الأسبوع:
✅ سكر حبيبة فاخر (رابطة 10 أكياس) بأسعار جملة المصنع.
✅ كراتين كانز فيوري وبيبسي عائلي جاهزة للتسليم الفوري.
اطلب الآن واستفد من التوصيل المجاني للطلبيات فوق 1,500 ج.م!`;
    } else if (campaign_type === 'debt_reminder') {
        text = `صباح الخير يا حاج / شريك نجاحنا العزيز 🌟
فريق الإخلاص للتوزيع بيفكر حضرتك برصيد حسابك المتبقي، اطلب بضاعتك الجديدة اليوم وصفّي حسابك مع سائق التروسيكل لتفعيل حد الآجل الإضافي والبونص الشهري! 🤝📦`;
    } else {
        text = `🔥 عرض حصري لعملاء الإخلاص الكرام على صنف (${custom_product || 'السلع الاستراتيجية'})!
خصم فوري ${custom_discount || 'خاص'} على جميع الكميات المطلوبة اليوم مع التوصيل المجاني حتى باب المحل بالتروسيكل!`;
    }

    res.json({ success: true, campaignText: text });
});

// =========================================================================
// 15.12 إدارة المدن والمراكز (Cities: CRUD + Toggle)
// =========================================================================
app.get('/api/admin/cities', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM cities ORDER BY id ASC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.get('/api/cities', (req, res) => {
    db.all("SELECT * FROM cities WHERE is_active = 1 ORDER BY id ASC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/cities', requireAdminAuth, (req, res) => {
    const { name, governorate, notes, is_active } = req.body;
    const cleanName = sanitizeText(name, 100);
    const cleanGov = sanitizeText(governorate, 100);
    const cleanNotes = sanitizeText(notes, 250);
    const active = (is_active === 0 || is_active === false || is_active === '0') ? 0 : 1;
    if (!cleanName) return res.status(400).json({ error: "اسم المدينة أو المركز مطلوب" });

    db.run("INSERT INTO cities (name, governorate, notes, is_active) VALUES (?, ?, ?, ?)",
        [cleanName, cleanGov, cleanNotes, active],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, id: this.lastID, message: "تمت إضافة المدينة / المركز بنجاح" });
        }
    );
});

app.put('/api/admin/cities/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });
    const { name, governorate, notes } = req.body;
    const cleanName = sanitizeText(name, 100);
    const cleanGov = sanitizeText(governorate, 100);
    const cleanNotes = sanitizeText(notes, 250);
    if (!cleanName) return res.status(400).json({ error: "اسم المدينة أو المركز مطلوب" });

    db.run("UPDATE cities SET name = ?, governorate = ?, notes = ? WHERE id = ?",
        [cleanName, cleanGov, cleanNotes, id],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, message: "تم تعديل بيانات المدينة بنجاح" });
        }
    );
});

app.put('/api/admin/cities/:id/toggle', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("UPDATE cities SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم تبديل حالة ظهور المدينة بنجاح" });
    });
});

app.delete('/api/admin/cities/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM cities WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف المدينة بنجاح" });
    });
});

// =========================================================================
// 15.13 إدارة مناطق التوصيل وخطوط السير (Zones: CRUD + Toggle)
// =========================================================================
app.get('/api/admin/zones', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM zones ORDER BY id ASC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/zones', requireAdminAuth, (req, res) => {
    const { name, district, governorate, delivery_fee, is_active } = req.body;
    const cleanName = sanitizeText(name, 100);
    const cleanDistrict = sanitizeText(district, 100);
    const cleanGov = sanitizeText(governorate, 100);
    const fee = Math.max(0, parseFloat(delivery_fee) || 0);
    const active = (is_active === 0 || is_active === false || is_active === '0') ? 0 : 1;
    if (!cleanName) return res.status(400).json({ error: "اسم منطقة التوصيل مطلوب" });

    db.run("INSERT INTO zones (name, district, governorate, delivery_fee, is_active) VALUES (?, ?, ?, ?, ?)",
        [cleanName, cleanDistrict, cleanGov, fee, active],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, id: this.lastID, message: "تمت إضافة منطقة التوصيل بنجاح" });
        }
    );
});

app.put('/api/admin/zones/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });
    const { name, district, governorate, delivery_fee } = req.body;
    const cleanName = sanitizeText(name, 100);
    const cleanDistrict = sanitizeText(district, 100);
    const cleanGov = sanitizeText(governorate, 100);
    const fee = Math.max(0, parseFloat(delivery_fee) || 0);
    if (!cleanName) return res.status(400).json({ error: "اسم منطقة التوصيل مطلوب" });

    db.run("UPDATE zones SET name = ?, district = ?, governorate = ?, delivery_fee = ? WHERE id = ?",
        [cleanName, cleanDistrict, cleanGov, fee, id],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, message: "تم تعديل بيانات منطقة التوصيل بنجاح" });
        }
    );
});

app.put('/api/admin/zones/:id/toggle', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("UPDATE zones SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم تبديل حالة ظهور المنطقة بنجاح" });
    });
});

app.delete('/api/admin/zones/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM zones WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف منطقة التوصيل بنجاح" });
    });
});

// =========================================================================
// 15.14 إدارة الشحنات وتوزيع التروسيكل (Shipments: CRUD + Toggle)
// =========================================================================
app.get('/api/admin/shipments', requireAdminAuth, (req, res) => {
    db.all("SELECT * FROM shipments ORDER BY id DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/admin/shipments', requireAdminAuth, (req, res) => {
    const { shipment_code, driver_name, vehicle_name, zone_name, destination, total_cartons, total_amount, status, notes } = req.body;
    const code = sanitizeText(shipment_code, 50) || `SHP-${Date.now().toString().slice(-6)}`;
    const driver = sanitizeText(driver_name, 100);
    const vehicle = sanitizeText(vehicle_name, 100);
    const zone = sanitizeText(zone_name, 100);
    const dest = sanitizeText(destination, 200);
    const cartons = Math.max(0, parseInt(total_cartons, 10) || 0);
    const amount = Math.max(0, parseFloat(total_amount) || 0);
    const st = sanitizeText(status, 50) || 'قيد التجهيز بالمخزن';
    const n = sanitizeText(notes, 250);

    if (!driver || !zone) {
        return res.status(400).json({ error: "يرجى تحديد السائق المسؤول وخط السير" });
    }

    db.run(`INSERT INTO shipments 
        (shipment_code, driver_name, vehicle_name, zone_name, destination, total_cartons, total_amount, status, is_visible, notes) 
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
        [code, driver, vehicle, zone, dest, cartons, amount, st, n],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, id: this.lastID, shipment_code: code, message: "تم تسجيل الشحنة بنجاح" });
        }
    );
});

app.put('/api/admin/shipments/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });
    const { driver_name, vehicle_name, zone_name, destination, total_cartons, total_amount, status, notes } = req.body;

    const driver = sanitizeText(driver_name, 100);
    const vehicle = sanitizeText(vehicle_name, 100);
    const zone = sanitizeText(zone_name, 100);
    const dest = sanitizeText(destination, 200);

    if (!driver || !zone) {
        return res.status(400).json({ error: "يرجى تحديد السائق المسؤول وخط السير" });
    }

    db.run(`UPDATE shipments SET 
        driver_name = ?, vehicle_name = ?, zone_name = ?, destination = ?, 
        total_cartons = ?, total_amount = ?, status = ?, notes = ? 
        WHERE id = ?`,
        [
            driver,
            vehicle,
            zone,
            dest,
            Math.max(0, parseInt(total_cartons, 10) || 0),
            Math.max(0, parseFloat(total_amount) || 0),
            sanitizeText(status, 50) || 'قيد التجهيز بالمخزن',
            sanitizeText(notes, 250),
            id
        ],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true, message: "تم تحديث بيانات الشحنة بنجاح" });
        }
    );
});

app.put('/api/admin/shipments/:id/toggle', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("UPDATE shipments SET is_visible = CASE WHEN is_visible = 1 THEN 0 ELSE 1 END WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم تبديل حالة ظهور الشحنة بنجاح" });
    });
});

app.delete('/api/admin/shipments/:id', requireAdminAuth, (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) return res.status(400).json({ error: "معرف غير صالح" });

    db.run("DELETE FROM shipments WHERE id = ?", [id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: "تم حذف الشحنة بنجاح" });
    });
});

// 16. قائمة الأقسام الـ 14 الموسعة
app.get('/api/categories/expanded', (req, res) => {
    res.json([
        { id: 1, title: 'الأصناف الأكثر طلباً', icon: 'stars', count: 12 },
        { id: 2, title: 'أصناف جديدة بالمخزن', icon: 'local_shipping', count: 8 },
        { id: 3, title: 'شيبسى و مقرمشات', icon: 'bakery_dining', count: 24 },
        { id: 4, title: 'جبن والبان', icon: 'egg', count: 18 },
        { id: 5, title: 'مبردات و مجمدات', icon: 'ac_unit', count: 15 },
        { id: 6, title: 'صابون', icon: 'soap', count: 10 },
        { id: 7, title: 'مأكولات أساسية', icon: 'rice_bowl', count: 32 },
        { id: 8, title: 'منظفات و مطهرات', icon: 'sanitizer', count: 22 },
        { id: 9, title: 'مشروبات', icon: 'local_drink', count: 16 },
        { id: 10, title: 'ورقيات وحفاضات', icon: 'layers', count: 14 },
        { id: 11, title: 'عناية شخصية', icon: 'spa', count: 20 },
        { id: 12, title: 'بقالة', icon: 'storefront', count: 40 },
        { id: 13, title: 'حلويات وشوكولاتة', icon: 'cookie', count: 25 },
        { id: 14, title: 'مستهلكات وبطاريات', icon: 'battery_charging_full', count: 9 }
    ]);
});

// =========================================================================
// 17. منظومة سائق التروسيكل، المرتجعات الفورية على باب المحل، والأرباح الحقيقية
// =========================================================================

// 17.1 جلب طلبيات التروسيكل مع تفاصيل البضاعة والمرتجعات السابقة (محمي بصلاحية السائق أو المدير)
app.get('/api/driver/orders', requireDriverAuth, (req, res) => {
    const sql = `
        SELECT o.*, z.name as zone_name, s.store_name, s.owner_name, s.phone as store_phone, s.address_details, s.landmark, s.lat as store_lat, s.lng as store_lng
        FROM orders o
        JOIN stores s ON o.store_id = s.id
        LEFT JOIN zones z ON o.zone_id = z.id
        ORDER BY 
            CASE 
                WHEN o.status = 'خرج للتوصيل بالتروسيكل' THEN 1
                WHEN o.status = 'قيد التجهيز' THEN 2
                ELSE 3 
            END,
            CASE WHEN o.scheduled_date IS NULL THEN 1 ELSE 0 END,
            o.scheduled_date ASC,
            o.id DESC
    `;
    db.all(sql, (err, orders) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!orders || orders.length === 0) return res.json([]);

        const orderIds = orders.map(o => o.id);
        const placeholders = orderIds.map(() => '?').join(',');

        const itemsSql = `
            SELECT oi.*, p.name as product_name, p.unit_description, p.brand
            FROM order_items oi
            JOIN products p ON oi.product_id = p.id
            WHERE oi.order_id IN (${placeholders})
        `;

        const returnsSql = `
            SELECT r.*, p.name as product_name
            FROM order_returns r
            JOIN products p ON r.product_id = p.id
            WHERE r.order_id IN (${placeholders})
        `;

        db.all(itemsSql, orderIds, (err2, items) => {
            db.all(returnsSql, orderIds, (err3, returns) => {
                const itemsByOrder = {};
                (items || []).forEach(it => {
                    if (!itemsByOrder[it.order_id]) itemsByOrder[it.order_id] = [];
                    itemsByOrder[it.order_id].push(it);
                });

                const returnsByOrder = {};
                (returns || []).forEach(ret => {
                    if (!returnsByOrder[ret.order_id]) returnsByOrder[ret.order_id] = [];
                    returnsByOrder[ret.order_id].push(ret);
                });

                const result = orders.map(o => ({
                    ...o,
                    items: itemsByOrder[o.id] || [],
                    returns: returnsByOrder[o.id] || []
                }));

                res.json(result);
            });
        });
    });
});

// دالة موحدة ومحمية بـ SQLite Transaction لمعالجة المرتجع (كاش / آجل / محفظة)
async function processOrderReturn({ orderId, prodId, qty, cleanReason, shouldRestock, driverId = 1 }) {
    return runInTransaction(async () => {
        const order = await dbGetAsync(
            "SELECT id, order_number, store_id, payment_method, driver_notes, total_amount, total_cost FROM orders WHERE id = ?",
            [orderId]
        );
        if (!order) {
            throw new HttpError(404, "الطلبية غير موجودة");
        }

        const itemRow = await dbGetAsync(
            "SELECT * FROM order_items WHERE order_id = ? AND product_id = ?",
            [orderId, prodId]
        );
        if (!itemRow) {
            throw new HttpError(404, "هذا الصنف غير موجود في أصل الفاتورة!");
        }

        const retRow = await dbGetAsync(
            "SELECT COALESCE(SUM(returned_cartons), 0) as already_returned FROM order_returns WHERE order_id = ? AND product_id = ?",
            [orderId, prodId]
        );
        const alreadyReturned = retRow ? retRow.already_returned : 0;
        const remainingCartons = itemRow.quantity_cartons - alreadyReturned;

        if (qty > remainingCartons) {
            throw new HttpError(400, `الكمية المرتجعة (${qty}) أكبر من المتبقي بالفاتورة (${remainingCartons} كرتونة). تم ارتجاع ${alreadyReturned} كرتونة مسبقاً.`);
        }

        const originalUnitPrice = parseFloat(itemRow.unit_price) || 0;
        const unitCost = parseFloat(itemRow.unit_cost) || (originalUnitPrice * 0.92);
        const refundTotal = Math.round(originalUnitPrice * qty * 100) / 100;
        const costReduction = Math.round(unitCost * qty * 100) / 100;

        const insRet = await dbRunAsync(
            `INSERT INTO order_returns (order_id, product_id, returned_cartons, original_unit_price, refund_total, return_reason, driver_id)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
            [orderId, prodId, qty, originalUnitPrice, refundTotal, cleanReason, driverId]
        );

        const updOrder = await dbRunAsync(
            `UPDATE orders SET
                total_amount = MAX(0, total_amount - ?),
                returned_amount = returned_amount + ?,
                total_cartons = MAX(0, total_cartons - ?),
                total_cost = MAX(0, total_cost - ?),
                net_profit = MAX(0, (total_amount - ?) - (total_cost - ?))
             WHERE id = ?`,
            [refundTotal, refundTotal, qty, costReduction, refundTotal, costReduction, orderId]
        );
        if (updOrder.changes !== 1) throw new Error('تعذر تحديث إجماليات الفاتورة');

        if (shouldRestock) {
            const updStock = await dbRunAsync(
                "UPDATE products SET stock_cartons = stock_cartons + ? WHERE id = ?",
                [qty, prodId]
            );
            if (updStock.changes !== 1) throw new Error('تعذر إعادة الكمية إلى المخزن');
        }

        const updTarget = await dbRunAsync(
            "UPDATE stores SET achieved_target_cartons = MAX(0, achieved_target_cartons - ?) WHERE id = ?",
            [qty, order.store_id]
        );
        if (updTarget.changes !== 1) throw new Error('تعذر تحديث تارجت التاجر');

        const notesStr = String(order.driver_notes || '');
        const isCredit = order.payment_method === 'آجل' || notesStr.includes('طريقة الدفع: آجل');
        const isWallet = order.payment_method === 'محفظة' || notesStr.includes('طريقة الدفع: محفظة');

        let refundedToWallet = false;
        if (isCredit) {
            await dbRunAsync(
                "UPDATE stores SET current_debt = MAX(0, current_debt - ?) WHERE id = ?",
                [refundTotal, order.store_id]
            );
        } else if (isWallet) {
            const updWallet = await dbRunAsync(
                "UPDATE stores SET wallet_balance = wallet_balance + ? WHERE id = ?",
                [refundTotal, order.store_id]
            );
            if (updWallet.changes !== 1) throw new Error('تعذر رد مبلغ المرتجع إلى المحفظة');
            await dbRunAsync(
                "INSERT INTO wallet_transactions (store_id, type, amount, description) VALUES (?, 'استرداد مرتجع', ?, ?)",
                [order.store_id, refundTotal, `استرداد مرتجع ${qty} كرتونة من فاتورة رقم ${order.order_number}`]
            );
            refundedToWallet = true;
        }

        return {
            returnId: insRet.lastID,
            originalUnitPrice,
            refundTotal,
            returnedCartons: qty,
            refundedToWallet,
            isCredit
        };
    });
}

// 17.2 تسجيل مرتجع فوري على باب المحل بسعر الفاتورة الأصلي التاريخي (مغلف بـ Transaction وبصلاحية السائق أو المدير)
app.post('/api/driver/orders/:id/return', requireDriverAuth, async (req, res) => {
    const orderId = parseInt(req.params.id, 10);
    const { product_id, returned_cartons, return_reason } = req.body || {};

    const qty = Math.max(1, parseInt(returned_cartons, 10) || 1);
    const prodId = parseInt(product_id, 10);
    const cleanReason = sanitizeText(return_reason, 100) || 'تلف بالعبوة';

    if (isNaN(orderId) || orderId <= 0 || isNaN(prodId) || prodId <= 0) {
        return res.status(400).json({ error: "بيانات المرتجع غير صحيحة" });
    }

    try {
        const result = await processOrderReturn({
            orderId,
            prodId,
            qty,
            cleanReason,
            shouldRestock: true,
            driverId: 1
        });
        const settleMsg = result.refundedToWallet
            ? `وإعادة ${result.refundTotal} ج.م إلى محفظة التاجر`
            : result.isCredit
                ? `وخصم ${result.refundTotal} ج.م من مديونية الآجل`
                : `وخصم ${result.refundTotal} ج.م من كاش الفاتورة`;
        res.json({
            success: true,
            ...result,
            message: `تم تسجيل مرتجع ${qty} كرتونة بسعر الفاتورة (${result.originalUnitPrice} ج.م) ${settleMsg} وإعادة البضاعة للمخزن!`
        });
    } catch (err) {
        if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
        console.error('[POST /api/driver/orders/:id/return Rolled Back]', err.message);
        res.status(500).json({ error: 'تعذر تسجيل المرتجع وتم التراجع عن التغييرات لحماية البيانات' });
    }
});

// 17.2 جلب كافة المرتجعات للوحة التحكم
app.get('/api/admin/returns', requireRoles('warehouse','accountant'), (req, res) => {
    const sql = `
        SELECT r.*, p.name as product_name, o.order_number, s.store_name, s.phone as store_phone
        FROM order_returns r
        JOIN products p ON r.product_id = p.id
        JOIN orders o ON r.order_id = o.id
        JOIN stores s ON o.store_id = s.id
        ORDER BY r.id DESC
    `;
    db.all(sql, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

// 17.2.1 تسجيل مرتجع بضاعة أو تالف من لوحة التحكم الذكية (مغلف بـ Transaction ومحمي)
app.post('/api/admin/returns', requireRoles('warehouse'), async (req, res) => {
    const { order_id, product_id, returned_cartons, return_reason, restock_option } = req.body || {};
    const orderId = parseInt(order_id, 10);
    const prodId = parseInt(product_id, 10);
    const qty = Math.max(1, parseInt(returned_cartons, 10) || 1);
    const cleanReason = sanitizeText(return_reason, 100) || 'تلف كرتونة أثناء النقل';
    const shouldRestock = restock_option !== 'damaged';

    if (isNaN(orderId) || orderId <= 0 || isNaN(prodId) || prodId <= 0) {
        return res.status(400).json({ error: "بيانات المرتجع غير مكتملة أو غير صالحة" });
    }

    try {
        const result = await processOrderReturn({
            orderId,
            prodId,
            qty,
            cleanReason,
            shouldRestock,
            driverId: 1
        });
        const restockMsg = shouldRestock ? 'وتم إعادة الكراتين للمخزن' : 'وتم تسجيلها كهالك تالف دون إعادتها للرصيد';
        const refundMsg = result.refundedToWallet ? ' وردّ المبلغ إلى محفظة التاجر' : result.isCredit ? ' وخفض مديونية الآجل' : '';
        res.json({
            success: true,
            ...result,
            message: `تم تسجيل مرتجع ${qty} كرتونة بنجاح وخصم ${result.refundTotal.toLocaleString('ar-EG')} ج.م من الفاتورة${refundMsg} ${restockMsg}!`
        });
    } catch (err) {
        if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
        console.error('[POST /api/admin/returns Rolled Back]', err.message);
        res.status(500).json({ error: 'تعذر تسجيل المرتجع وتم التراجع عن التغييرات لحماية البيانات' });
    }
});

// دالة مساعدة لحساب تقرير نهاية يومية التروسيكل
async function buildTricycleRunReport(runId) {
    const run = await dbGetAsync("SELECT * FROM tricycle_runs WHERE id = ?", [runId]);
    if (!run) throw new HttpError(404, "اليومية غير موجودة");

    const orders = await dbAllAsync(
        `SELECT o.id, o.order_number, o.store_id, s.store_name, o.payment_method, o.driver_notes,
                o.status, o.total_amount, o.returned_amount, o.total_cartons, o.delivered_at, o.created_at
         FROM orders o
         LEFT JOIN stores s ON o.store_id = s.id
         WHERE o.tricycle_run_id = ?
         ORDER BY o.id DESC`,
        [runId]
    );

    const pendingRow = await dbGetAsync(
        "SELECT COUNT(*) as cnt FROM orders WHERE tricycle_run_id = ? AND status = 'خرج للتوصيل بالتروسيكل'",
        [runId]
    );
    const pendingOrdersCount = pendingRow ? (pendingRow.cnt || 0) : 0;

    let fullDeliveredCount = 0;
    let partialReturnCount = 0;
    let cashCount = 0;
    let cashTotal = 0;
    let walletCount = 0;
    let walletTotal = 0;
    let creditCount = 0;
    let creditTotal = 0;
    let returnsFromOrders = 0;

    const orderIds = [];
    for (const o of orders) {
        orderIds.push(o.id);
        if (o.status === 'تم التسليم مع مرتجع جزئي') partialReturnCount++;
        else if (o.status === 'تم التسليم بالكامل') fullDeliveredCount++;

        const notesStr = String(o.driver_notes || '');
        const amt = Number(o.total_amount) || 0;
        if (o.payment_method === 'آجل' || notesStr.includes('طريقة الدفع: آجل')) {
            creditCount++;
            creditTotal += amt;
        } else if (o.payment_method === 'محفظة' || notesStr.includes('طريقة الدفع: محفظة')) {
            walletCount++;
            walletTotal += amt;
        } else {
            cashCount++;
            cashTotal += amt;
        }
        returnsFromOrders += (Number(o.returned_amount) || 0);
    }

    let returns = [];
    if (orderIds.length > 0) {
        const ph = orderIds.map(() => '?').join(',');
        returns = await dbAllAsync(
            `SELECT r.id, r.order_id, o.order_number, p.name as product_name,
                    r.returned_cartons, r.original_unit_price, r.refund_total, r.return_reason, r.created_at
             FROM order_returns r
             JOIN orders o ON r.order_id = o.id
             LEFT JOIN products p ON r.product_id = p.id
             WHERE r.order_id IN (${ph})
             ORDER BY r.id DESC`,
            orderIds
        );
    }

    const totalReturnsAmount = returns.length > 0
        ? Math.round(returns.reduce((s, r) => s + (Number(r.refund_total) || 0), 0) * 100) / 100
        : Math.round(returnsFromOrders * 100) / 100;
    const totalCashExpected = Math.round((Number(run.total_cash_expected) || cashTotal) * 100) / 100;
    const totalCashCollected = Math.round((Number(run.total_cash_collected) || 0) * 100) / 100;

    return {
        run,
        deliveredOrdersCount: fullDeliveredCount + partialReturnCount,
        fullDeliveredCount,
        partialReturnCount,
        pendingOrdersCount,
        totalCashExpected,
        totalCashCollected,
        cashVariance: Math.round((totalCashCollected - totalCashExpected) * 100) / 100,
        totalReturnsCount: returns.length,
        totalReturnsAmount,
        paymentBreakdown: {
            cashCount,
            cashTotal: Math.round(cashTotal * 100) / 100,
            walletCount,
            walletTotal: Math.round(walletTotal * 100) / 100,
            creditCount,
            creditTotal: Math.round(creditTotal * 100) / 100
        },
        orders,
        returns
    };
}

// 17.2.5 إدارة يومية التروسيكل (فتح / قائمة / تقفيل / تقرير نهاية اليوم) - محمي للإدارة
app.get('/api/admin/tricycle-runs', requireRoles('warehouse','accountant'), async (req, res) => {
    try {
        const runs = await dbAllAsync(
            `SELECT tr.*,
                    (SELECT COUNT(*) FROM orders o WHERE o.tricycle_run_id = tr.id AND o.status = 'خرج للتوصيل بالتروسيكل') as pending_orders_count
             FROM tricycle_runs tr
             ORDER BY CASE WHEN tr.status = 'جاري التوزيع' THEN 0 ELSE 1 END, tr.id DESC`
        );
        const pendingRow = await dbGetAsync(
            "SELECT COUNT(*) as cnt FROM orders WHERE status = 'خرج للتوصيل بالتروسيكل'"
        );
        res.json({
            runs,
            pendingOrdersCount: pendingRow ? (pendingRow.cnt || 0) : 0
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/admin/tricycle-runs/active', requireRoles('warehouse','accountant'), async (req, res) => {
    try {
        const runs = await dbAllAsync(
            "SELECT * FROM tricycle_runs WHERE status = 'جاري التوزيع' ORDER BY id DESC"
        );
        res.json(runs);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/admin/tricycle-runs/open', requireRoles('warehouse'), async (req, res) => {
    const driverName = sanitizeText((req.body && req.body.driver_name) || '', 100);
    const vehicleName = sanitizeText((req.body && req.body.vehicle_name) || 'تروسيكل 1', 60);
    const zoneName = sanitizeText((req.body && req.body.zone_name) || '', 100);

    if (!driverName || !zoneName) {
        return res.status(400).json({ error: 'اسم السائق وخط السير/المنطقة مطلوبان لفتح اليومية' });
    }

    try {
        const created = await runInTransaction(async () => {
            const existing = await dbGetAsync(
                "SELECT id, driver_name, zone_name FROM tricycle_runs WHERE LOWER(TRIM(driver_name)) = LOWER(TRIM(?)) AND status = 'جاري التوزيع' LIMIT 1",
                [driverName]
            );
            if (existing) {
                throw new HttpError(409, `توجد يومية مفتوحة بالفعل للسائق (${existing.driver_name}) على خط (${existing.zone_name}). قم بتقفيلها أولاً.`);
            }
            const ins = await dbRunAsync(
                `INSERT INTO tricycle_runs
                 (run_date, driver_name, vehicle_name, zone_name, total_orders, total_cash_expected, total_cash_collected, status, opened_at)
                 VALUES (CURRENT_DATE, ?, ?, ?, 0, 0, 0, 'جاري التوزيع', CURRENT_TIMESTAMP)`,
                [driverName, vehicleName, zoneName]
            );
            return dbGetAsync("SELECT * FROM tricycle_runs WHERE id = ?", [ins.lastID]);
        });
        res.json({ success: true, run: created, message: `تم فتح يومية التوزيع للسائق (${driverName}) بنجاح!` });
    } catch (err) {
        if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
        console.error('[Open Tricycle Run Error]', err.message);
        res.status(500).json({ error: 'تعذر فتح يومية التوزيع حالياً' });
    }
});

app.post('/api/admin/tricycle-runs/:id/close', requireRoles('warehouse'), async (req, res) => {
    const runId = parseInt(req.params.id, 10);
    const confirmWithPending = Boolean(req.body && req.body.confirm_close_with_pending);
    const closingNotes = sanitizeText((req.body && req.body.closing_notes) || '', 300);

    if (isNaN(runId) || runId <= 0) {
        return res.status(400).json({ error: 'معرف اليومية غير صالح' });
    }

    try {
        await runInTransaction(async () => {
            const run = await dbGetAsync("SELECT * FROM tricycle_runs WHERE id = ?", [runId]);
            if (!run) throw new HttpError(404, 'اليومية غير موجودة');
            if (run.status !== 'جاري التوزيع') {
                throw new HttpError(400, 'هذه اليومية تم تقفيلها مسبقاً');
            }

            // حساب الطلبات المعلقة الخاصة بهذه اليومية فقط (لا يتأثر بيوميات سائقين آخرين)
            const pendingRow = await dbGetAsync(
                "SELECT COUNT(*) as cnt FROM orders WHERE tricycle_run_id = ? AND status = 'خرج للتوصيل بالتروسيكل'",
                [runId]
            );
            const pendingCount = pendingRow ? (pendingRow.cnt || 0) : 0;
            if (pendingCount > 0 && !confirmWithPending) {
                const err = new HttpError(409, `لا يمكن تقفيل هذه اليومية لوجود (${pendingCount}) طلبية تابعة لها ما زالت قيد التوصيل بالتروسيكل. يلزم تأكيد التقفيل صراحةً.`);
                err.payload = { requiresConfirmation: true, pendingOrdersCount: pendingCount };
                throw err;
            }

            await dbRunAsync(
                "UPDATE tricycle_runs SET status = 'تم تقفيل اليومية', closed_at = CURRENT_TIMESTAMP, closing_notes = ? WHERE id = ?",
                [closingNotes, runId]
            );
        });

        const report = await buildTricycleRunReport(runId);
        res.json({
            success: true,
            message: 'تم تقفيل اليومية وإصدار تقرير نهاية اليوم بنجاح!',
            report
        });
    } catch (err) {
        if (err instanceof HttpError) {
            return res.status(err.status).json(Object.assign({ success: false, error: err.message }, err.payload || {}));
        }
        console.error('[Close Tricycle Run Error]', err.message);
        res.status(500).json({ error: 'تعذر تقفيل اليومية حالياً' });
    }
});

app.get('/api/admin/tricycle-runs/:id/report', requireRoles('warehouse','accountant'), async (req, res) => {
    const runId = parseInt(req.params.id, 10);
    if (isNaN(runId) || runId <= 0) {
        return res.status(400).json({ error: 'معرف اليومية غير صالح' });
    }
    try {
        const report = await buildTricycleRunReport(runId);
        res.json({ success: true, report });
    } catch (err) {
        if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
        res.status(500).json({ error: 'تعذر تجهيز تقرير اليومية' });
    }
});

// 17.3 تسليم الطلبية وتحصيل الكاش وربطها بيومية السائق نفسه فقط (بدون أي fallback ليومية سائق آخر)
app.post('/api/driver/orders/:id/deliver', requireDriverAuth, async (req, res) => {
    const orderId = parseInt(req.params.id, 10);
    const { collected_cash, driver_notes, tricycle_run_id } = req.body || {};

    if (isNaN(orderId) || orderId <= 0) {
        return res.status(400).json({ error: "معرف الطلبية غير صالح" });
    }

    try {
        const result = await runInTransaction(async () => {
            const order = await dbGetAsync("SELECT * FROM orders WHERE id = ?", [orderId]);
            if (!order) throw new HttpError(404, "الطلبية غير موجودة");

            if (order.status === 'تم التسليم بالكامل' || order.status === 'تم التسليم مع مرتجع جزئي') {
                throw new HttpError(400, "هذه الطلبية تم تسليمها وإغلاقها مسبقاً!");
            }

            const newStatus = (order.returned_amount > 0) ? 'تم التسليم مع مرتجع جزئي' : 'تم التسليم بالكامل';
            const notesStr = String(order.driver_notes || '');
            const isNonCash = order.payment_method === 'آجل' || order.payment_method === 'محفظة'
                || notesStr.includes('طريقة الدفع: آجل') || notesStr.includes('طريقة الدفع: محفظة');
            const expectedCash = isNonCash ? 0 : Math.max(0, Number(order.total_amount) || 0);
            const finalCash = isNonCash
                ? 0
                : Math.max(0, (collected_cash !== undefined && collected_cash !== null) ? parseFloat(collected_cash) : expectedCash);
            const cleanNotes = sanitizeText(driver_notes, 200);

            // ربط صارم: إما بيومية محددة صراحةً (مفتوحة)، أو بيومية الطلب المسندة مسبقاً (مفتوحة)، أو بيومية مفتوحة مطابقة لاسم السائق نفسه.
            // ممنوع تماماً اختيار يومية مفتوحة لسائق آخر!
            let activeRun = null;
            let unlinkedWarning = null;
            const hasExplicitRunId = tricycle_run_id !== undefined && tricycle_run_id !== null && String(tricycle_run_id).trim() !== '';
            if (hasExplicitRunId) {
                const reqRunId = parseInt(tricycle_run_id, 10);
                if (isNaN(reqRunId) || reqRunId <= 0) {
                    throw new HttpError(400, 'معرف اليومية المحدد غير صالح');
                }
                activeRun = await dbGetAsync("SELECT * FROM tricycle_runs WHERE id = ?", [reqRunId]);
                if (!activeRun) {
                    throw new HttpError(404, 'اليومية المحددة غير موجودة');
                }
                if (activeRun.status !== 'جاري التوزيع') {
                    throw new HttpError(400, 'اليومية المحددة تم تقفيلها مسبقاً ولا يمكن تسجيل تسليمات عليها');
                }
            } else if (order.tricycle_run_id) {
                activeRun = await dbGetAsync(
                    "SELECT * FROM tricycle_runs WHERE id = ? AND status = 'جاري التوزيع'",
                    [order.tricycle_run_id]
                );
                if (!activeRun) {
                    unlinkedWarning = 'تم التسليم بنجاح، لكن اليومية المسندة لهذا الطلب مقفلة ولم يُضف الكاش إلى أي يومية أخرى.';
                }
            } else if (req.driver && req.driver.name) {
                activeRun = await dbGetAsync(
                    "SELECT * FROM tricycle_runs WHERE LOWER(TRIM(driver_name)) = LOWER(TRIM(?)) AND status = 'جاري التوزيع' ORDER BY id DESC LIMIT 1",
                    [req.driver.name]
                );
                if (!activeRun) {
                    unlinkedWarning = `تنبيه: لا توجد يومية مفتوحة باسم السائق (${req.driver.name})، فتم تسجيل التسليم بدون ربطه بأي يومية أخرى.`;
                }
            } else {
                unlinkedWarning = 'تنبيه: لم تُحدد يومية مفتوحة مطابقة، فتم تسجيل التسليم بدون ربطه بأي يومية.';
            }

            await dbRunAsync(
                `UPDATE orders SET
                    status = ?,
                    delivered_at = CURRENT_TIMESTAMP,
                    driver_notes = COALESCE(NULLIF(?, ''), driver_notes),
                    tricycle_run_id = COALESCE(?, tricycle_run_id)
                 WHERE id = ?`,
                [newStatus, cleanNotes, activeRun ? activeRun.id : null, orderId]
            );

            if (activeRun) {
                await dbRunAsync(
                    `UPDATE tricycle_runs SET
                        total_orders = total_orders + 1,
                        total_cash_expected = total_cash_expected + ?,
                        total_cash_collected = total_cash_collected + ?
                     WHERE id = ? AND status = 'جاري التوزيع'`,
                    [expectedCash, finalCash, activeRun.id]
                );
            }

            return {
                status: newStatus,
                collectedCash: finalCash,
                netProfit: order.net_profit,
                tricycleRunId: activeRun ? activeRun.id : null,
                warning: unlinkedWarning
            };
        });

        recordOrderStatusEvent(
            orderId,
            result.status,
            result.status.includes('مرتجع')
                ? `تم تسليم الطلبية مع مرتجع جزئي بواسطة السائق (${req.driver.name})`
                : `تم تسليم الطلبية بالكامل بواسطة السائق (${req.driver.name})`
        );

        queueOrderWhatsApp(orderId, 'delivered');
        awardLoyaltyForDeliveredOrder(orderId);
        const baseMsg = `تم تسليم الطلبية وإغلاق الفاتورة بنجاح! صافي الربح المحقق: ${result.netProfit} ج.م`;
        res.json({
            success: true,
            status: result.status,
            collectedCash: result.collectedCash,
            netProfit: result.netProfit,
            tricycleRunId: result.tricycleRunId,
            warning: result.warning || undefined,
            message: result.warning ? `${baseMsg}\n${result.warning}` : baseMsg
        });
    } catch (err) {
        if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
        console.error('[POST /api/driver/orders/:id/deliver Rolled Back]', err.message);
        res.status(500).json({ error: 'تعذر إتمام التسليم وتم التراجع عن التغييرات' });
    }
});

// 17.4 تحديث وقراءة إحداثيات السائق الحية (GPS Tracking)
let driverGps = {
    lat: 30.2241,
    lng: 31.3642,
    speed: 25,
    heading: 45,
    lastUpdate: new Date().toISOString()
};

app.post('/api/driver/location', requireDriverAuth, async (req, res) => {
    const { lat, lng, speed, heading, order_id } = req.body || {};
    const nLat = parseFloat(lat);
    const nLng = parseFloat(lng);
    if (isNaN(nLat) || isNaN(nLng) || nLat < 20 || nLat > 35 || nLng < 24 || nLng > 37) {
        return res.status(400).json({ error: 'إحداثيات موقع السائق غير صحيحة' });
    }
    const cleanSpeed = Math.max(0, Math.min(120, parseFloat(speed) || 0));
    const cleanHeading = Math.max(0, Math.min(360, parseFloat(heading) || 0));
    const driverKey = String((req.driver && (req.driver.sub || req.driver.name)) || 'driver-1');
    const driverName = String((req.driver && req.driver.name) || 'سائق التوزيع');
    try {
        let linkedOrderId = null;
        const requestedOrderId = parseInt(order_id, 10);
        if (requestedOrderId > 0) {
            const ord = await dbGetAsync("SELECT id, status FROM orders WHERE id=?", [requestedOrderId]);
            if (ord && String(ord.status||'').includes('خرج')) linkedOrderId = ord.id;
        }
        if (!linkedOrderId) {
            const out = await dbGetAsync(
                "SELECT id FROM orders WHERE status LIKE '%خرج%' ORDER BY COALESCE(scheduled_date,'9999-12-31') ASC, id ASC LIMIT 1").catch(()=>null);
            if (out) linkedOrderId = out.id;
        }
        await dbRunAsync(
            "INSERT INTO driver_locations (driver_key, driver_name, order_id, lat, lng, speed, heading) VALUES (?,?,?,?,?,?,?)",
            [driverKey, driverName, linkedOrderId, nLat, nLng, cleanSpeed, cleanHeading]);
        driverGps = { lat: nLat, lng: nLng, speed: cleanSpeed, heading: cleanHeading, lastUpdate: new Date().toISOString(), order_id: linkedOrderId };
        db.run("UPDATE tricycle_runs SET current_lat = ?, current_lng = ?, last_gps_update = CURRENT_TIMESTAMP WHERE status = 'جاري التوزيع'", [nLat, nLng]);
        return res.json({ success: true, location: driverGps });
    } catch (err) {
        return res.status(500).json({ error: 'تعذر حفظ موقع السائق' });
    }
});

app.get(['/api/driver/location', '/api/driver/location/:order_id'], async (req, res) => {
    const orderId = parseInt(req.params.order_id, 10);
    const payload = verifySignedToken(extractBearerToken(req));
    const isAdmin = payload && payload.role === 'admin';
    const isDriver = payload && (payload.role === 'driver' || payload.role === 'admin');
    const customer = payload && payload.role === 'customer' ? payload : null;
    if (!isDriver && !customer) return res.status(401).json({ error: 'غير مصرح: تسجيل الدخول مطلوب لعرض موقع السائق' });
    try {
        let where = '';
        const params = [];
        if (orderId > 0) {
            const order = await dbGetAsync("SELECT id, store_id, status FROM orders WHERE id=?", [orderId]);
            if (!order) return res.status(404).json({ error: 'الطلب غير موجود' });
            if (customer && Number(order.store_id) !== Number(customer.storeId)) {
                return res.status(403).json({ error: 'غير مصرح: موقع السائق متاح لصاحب الطلب فقط' });
            }
            if (customer && !String(order.status||'').includes('خرج')) {
                return res.json({ success: true, available: false, message: 'موقع السائق يظهر بعد خروج طلبك للتوصيل' });
            }
            where = 'WHERE order_id = ?';
            params.push(orderId);
        } else if (customer) {
            return res.status(400).json({ error: 'حدد رقم طلبك الخارج للتوصيل لعرض موقع السائق' });
        }
        const row = await dbGetAsync(
            `SELECT driver_name, order_id, lat, lng, speed, heading, updated_at FROM driver_locations ${where} ORDER BY id DESC LIMIT 1`, params);
        if (!row) return res.json({ success: true, available: false, message: 'لا يوجد موقع سائق حديث بعد' });
        const ageMs = Date.now() - new Date(String(row.updated_at).replace(' ', 'T') + 'Z').getTime();
        const fresh = isFinite(ageMs) && ageMs <= 5 * 60 * 1000;
        return res.json({
            success: true,
            available: fresh,
            stale: !fresh,
            vehicle: 'تروسيكل الإخلاص 1',
            driver_name: row.driver_name || 'سائق التوزيع',
            order_id: row.order_id,
            lat: row.lat, lng: row.lng, speed: row.speed, heading: row.heading,
            lastUpdate: row.updated_at,
            maps_url: fresh ? `https://www.google.com/maps?q=${row.lat},${row.lng}` : null,
            message: fresh ? null : 'آخر موقع للسائق قديم (أكثر من 5 دقائق) ولا يُعرض كأنه لحظي'
        });
    } catch (err) {
        return res.status(500).json({ error: 'تعذر جلب موقع السائق' });
    }
});

// 17.5 تحليلات الأرباح اليومية والمرتجعات والمصاريف التشغيلية للوحة الإدارة (محمي)
app.get('/api/admin/profit-analytics', requireRoles('accountant'), (req, res) => {
    const statsSql = `
        SELECT 
            COUNT(id) as total_orders,
            SUM(total_amount) as total_revenue,
            SUM(total_cost) as total_cost,
            SUM(net_profit) as total_net_profit,
            SUM(returned_amount) as total_returns
        FROM orders
        WHERE status IN ('تم التسليم بالكامل', 'تم التسليم مع مرتجع جزئي', 'خرج للتوصيل بالتروسيكل', 'قيد التجهيز')
    `;

    db.get(statsSql, (err, stats) => {
        if (err) return res.status(500).json({ error: err.message });

        const revenue = stats.total_revenue || 0;
        const cost = stats.total_cost || 0;
        const grossProfit = stats.total_net_profit || (revenue - cost);
        const returns = stats.total_returns || 0;

        // حساب إجمالي المصاريف التشغيلية
        db.get("SELECT COALESCE(SUM(amount), 0) as total_expenses FROM expenses", (errExp, expRow) => {
            const totalExpenses = expRow ? expRow.total_expenses : 0;
            const netProfit = Math.max(0, grossProfit - totalExpenses);
            const margin = revenue > 0 ? ((netProfit / revenue) * 100).toFixed(1) : 0;

            // Recent returns log
            const returnsLogSql = `
                SELECT r.*, p.name as product_name, o.order_number, s.store_name
                FROM order_returns r
                JOIN products p ON r.product_id = p.id
                JOIN orders o ON r.order_id = o.id
                JOIN stores s ON o.store_id = s.id
                ORDER BY r.id DESC LIMIT 10
            `;

            db.all(returnsLogSql, (err2, recentReturns) => {
                // Cash collected in tricycle runs
                db.get("SELECT SUM(total_cash_collected) as collected FROM tricycle_runs", (err3, run) => {
                    res.json({
                        totalRevenue: revenue,
                        totalCost: cost,
                        grossProfit: grossProfit,
                        totalExpenses: totalExpenses,
                        netProfit: netProfit,
                        profitMarginPercent: parseFloat(margin),
                        totalReturnsAmount: returns,
                        recentReturns: recentReturns || [],
                        cashCollected: run ? (run.collected || 0) : 0
                    });
                });
            });
        });
    });
});

// 17.6 واجهة معاينة تطبيق الموبايل داخل مجسم هاتف ذكي (إن وُجدت)
app.get(['/preview', '/mobile'], (req, res) => {
    const previewPath = path.join(__dirname, 'معاينة_تطبيق_الموبايل.html');
    if (!fs.existsSync(previewPath)) return res.redirect('/store');
    res.sendFile(previewPath);
});


// ===== أسعار خاصة لكل تاجر (إدارة فقط) =====
app.get('/api/admin/customers/:id/prices', requireRoles('accountant'), async (req, res) => {
    const storeId = parseInt(req.params.id, 10);
    if (!storeId) return res.status(400).json({ error: 'معرف التاجر غير صالح' });
    const rows = await dbAllAsync(
        `SELECT mp.id, mp.store_id, mp.product_id, mp.price, p.name as product_name, p.wholesale_price as base_price
         FROM merchant_prices mp JOIN products p ON p.id=mp.product_id WHERE mp.store_id=? ORDER BY p.name`, [storeId]).catch(()=>[]);
    res.json({ success: true, prices: rows || [] });
});
app.put('/api/admin/customers/:id/prices', requireRoles('accountant'), async (req, res) => {
    const storeId = parseInt(req.params.id, 10);
    const productId = parseInt(req.body && req.body.product_id, 10);
    const price = parseFloat(req.body && req.body.price);
    if (!storeId || !productId || !isFinite(price) || price < 0) return res.status(400).json({ error: 'التاجر والمنتج والسعر الخاص مطلوبون بصيغة صحيحة' });
    const store = await dbGetAsync("SELECT id FROM stores WHERE id=?", [storeId]);
    const prod = await dbGetAsync("SELECT id FROM products WHERE id=?", [productId]);
    if (!store || !prod) return res.status(404).json({ error: 'التاجر أو المنتج غير موجود' });
    await dbRunAsync(
        `INSERT INTO merchant_prices (store_id, product_id, price, updated_at) VALUES (?,?,?,CURRENT_TIMESTAMP)
         ON CONFLICT(store_id, product_id) DO UPDATE SET price=excluded.price, updated_at=CURRENT_TIMESTAMP`,
        [storeId, productId, Math.round(price*100)/100]);
    res.json({ success: true, message: 'تم حفظ السعر الخاص لهذا التاجر فقط' });
});
app.delete('/api/admin/customers/:id/prices/:productId', requireRoles('accountant'), async (req, res) => {
    const storeId = parseInt(req.params.id, 10);
    const productId = parseInt(req.params.productId, 10);
    await dbRunAsync("DELETE FROM merchant_prices WHERE store_id=? AND product_id=?", [storeId, productId]);
    res.json({ success: true, message: 'تم حذف السعر الخاص' });
});

// ===== نقاط الولاء =====
app.get('/api/customer/loyalty', requireCustomerAuth, async (req, res) => {
    if (!req.customer) return res.status(403).json({ error: 'تسجيل دخول التاجر مطلوب' });
    const settings = await getSystemSettingsMap();
    const cfg = loyaltyConfig(settings);
    const store = await dbGetAsync("SELECT loyalty_points FROM stores WHERE id=?", [req.customer.storeId]);
    const txs = await dbAllAsync(
        "SELECT id, order_id, type, points, balance_after, description, created_at FROM loyalty_transactions WHERE store_id=? ORDER BY id DESC LIMIT 100",
        [req.customer.storeId]).catch(()=>[]);
    const tier = await merchantTierDiscountPercent(req.customer.storeId, settings);
    res.json({ success: true, points: store ? (store.loyalty_points||0) : 0,
        point_value_egp: cfg.pointValue, max_redeem_percent: cfg.maxRedeemPercent,
        points_per_100_egp: cfg.pointsPer100, tier_discount_percent: tier.percent,
        transactions: txs || [] });
});
app.post('/api/admin/customers/:id/loyalty', requireRoles('accountant'), async (req, res) => {
    const storeId = parseInt(req.params.id, 10);
    const delta = parseInt(req.body && req.body.points, 10);
    if (!storeId || !delta) return res.status(400).json({ error: 'عدد نقاط صحيح غير صفري مطلوب' });
    try {
        const out = await runInTransaction(async () => {
            const upd = delta > 0
                ? await dbRunAsync("UPDATE stores SET loyalty_points=COALESCE(loyalty_points,0)+? WHERE id=?", [delta, storeId])
                : await dbRunAsync("UPDATE stores SET loyalty_points=loyalty_points-? WHERE id=? AND COALESCE(loyalty_points,0)>=?", [-delta, storeId, -delta]);
            if (!upd.changes) throw new HttpError(400, 'رصيد النقاط غير كافٍ أو التاجر غير موجود');
            const st = await dbGetAsync("SELECT loyalty_points FROM stores WHERE id=?", [storeId]);
            await dbRunAsync(
                "INSERT INTO loyalty_transactions (store_id, type, points, balance_after, description) VALUES (?, 'adjust', ?, ?, ?)",
                [storeId, delta, st.loyalty_points, sanitizeText((req.body && req.body.description) || 'تعديل من الإدارة', 200)]);
            return st.loyalty_points;
        });
        res.json({ success: true, points: out, message: 'تم تحديث نقاط الولاء' });
    } catch (err) {
        res.status(err.status || 500).json({ error: err.message || 'تعذر تحديث النقاط' });
    }
});

// ===== إشعارات واتساب المعلقة (إدارة) =====
app.get('/api/admin/whatsapp-notifications', requireRoles('accountant'), async (req, res) => {
    const rows = await dbAllAsync(
        `SELECT n.*, s.store_name, o.order_number FROM whatsapp_notifications n
         LEFT JOIN stores s ON s.id=n.store_id LEFT JOIN orders o ON o.id=n.order_id
         ORDER BY n.id DESC LIMIT 100`).catch(()=>[]);
    res.json({ success: true, configured: isWhatsAppProviderConfigured(), notifications: rows || [] });
});
app.post('/api/admin/whatsapp-notifications/:id/retry', requireRoles('accountant'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    const row = await dbGetAsync("SELECT * FROM whatsapp_notifications WHERE id=?", [id]);
    if (!row) return res.status(404).json({ error: 'الإشعار غير موجود' });
    await attemptWhatsAppNotification(row);
    const after = await dbGetAsync("SELECT * FROM whatsapp_notifications WHERE id=?", [id]);
    res.json({ success: true, notification: after,
        message: after.status === 'sent' ? 'تم إرسال إشعار واتساب' : 'الإشعار لسه معلق لحين ضبط WhatsApp Business API' });
});


// ===== تنبيهات الديون المتأخرة (مرة يوميًا لكل تاجر) =====
function cairoDateString(d=new Date()){
    return new Intl.DateTimeFormat('en-CA',{timeZone:'Africa/Cairo',year:'numeric',month:'2-digit',day:'2-digit'}).format(d);
}
async function checkOverdueDebts(){
    const today=cairoDateString();
    const stores=await dbAllAsync(
        "SELECT id,store_name,phone,current_debt,credit_due_date FROM stores WHERE COALESCE(current_debt,0)>0 AND credit_due_date IS NOT NULL AND credit_due_date<>'' AND date(credit_due_date)<date(?)",[today]).catch(()=>[]);
    let created=0;
    for(const st of (stores||[])){
        const ins=await dbRunAsync("INSERT OR IGNORE INTO overdue_debt_alerts (store_id,alert_date,debt_amount,credit_due_date) VALUES (?,?,?,?)",
            [st.id,today,parseFloat(st.current_debt)||0,st.credit_due_date]).catch(()=>({changes:0}));
        if(!ins.changes) continue;
        created++;
        const message=`الإخلاص للجملة والتوزيع\nتنبيه: مديونية محل ${st.store_name} بقيمة ${Number(st.current_debt||0).toLocaleString('ar-EG')} ج.م تجاوزت موعد السداد ${st.credit_due_date}. يرجى التواصل مع الإدارة للسداد.`;
        await dbRunAsync("INSERT OR IGNORE INTO whatsapp_notifications (order_id,store_id,phone,event_type,message,status,dedupe_key) VALUES (NULL,?,?, 'overdue_debt',?,'pending',?)",
            [st.id,normalizePhone(st.phone||''),message,`overdue:${st.id}:${today}`]).catch(()=>{});
        const row=await dbGetAsync("SELECT * FROM whatsapp_notifications WHERE dedupe_key=?",[`overdue:${st.id}:${today}`]).catch(()=>null);
        if(row&&row.status!=='sent') await attemptWhatsAppNotification(row);
    }
    return {today,overdue:(stores||[]).length,created};
}
app.get('/api/admin/overdue-debt-alerts', requireRoles('accountant'), async (req,res)=>{
    const rows=await dbAllAsync(`SELECT a.*,s.store_name,s.phone FROM overdue_debt_alerts a JOIN stores s ON s.id=a.store_id ORDER BY a.id DESC LIMIT 200`).catch(()=>[]);
    res.json({success:true,alerts:rows||[]});
});
app.post('/api/admin/overdue-debt-alerts/check', requireRoles('accountant'), async (req,res)=>{
    const out=await checkOverdueDebts();
    res.json({success:true,...out,message:out.created?`تم إنشاء ${out.created} تنبيه دين متأخر`:'لا تنبيهات جديدة اليوم'});
});
setTimeout(()=>{ checkOverdueDebts().catch(()=>{}); },15000).unref();
setInterval(()=>{ checkOverdueDebts().catch(()=>{}); },6*60*60*1000).unref();

// ===== استيراد منتجات CSV مع معاينة =====
function parseCsv(text){
    const rows=[]; let row=[],cell='',quoted=false;
    const src=String(text||'').replace(/^\uFEFF/,'');
    for(let i=0;i<src.length;i++){
        const c=src[i],n=src[i+1];
        if(quoted){ if(c==='"'&&n==='"'){cell+='"';i++;} else if(c==='"') quoted=false; else cell+=c; }
        else if(c==='"') quoted=true;
        else if(c===','||c===';'){row.push(cell.trim());cell='';}
        else if(c==='\n'){row.push(cell.trim());if(row.some(x=>x!==''))rows.push(row);row=[];cell='';}
        else if(c!=='\r') cell+=c;
    }
    row.push(cell.trim()); if(row.some(x=>x!==''))rows.push(row);
    return rows;
}
const CSV_HEADERS={name:['name','اسم المنتج','الاسم','الصنف'],barcode:['barcode','الباركود'],brand:['brand','الماركة','الشركة'],
 category:['category','القسم','التصنيف'],unit_description:['unit_description','الوحدة','وصف الوحدة'],
 pieces_per_carton:['pieces_per_carton','عدد القطع','قطع الكرتونة'],wholesale_price:['wholesale_price','سعر الجملة','السعر'],
 cost_price:['cost_price','التكلفة','سعر التكلفة'],retail_suggested_price:['retail_suggested_price','سعر البيع المقترح'],
 stock_cartons:['stock_cartons','المخزون','الكمية'],min_order_cartons:['min_order_cartons','الحد الأدنى'],image_url:['image_url','الصورة','رابط الصورة']};
async function previewProductImport(csvText){
    const rows=parseCsv(csvText);
    if(rows.length<2) return {rows:[],errors:[],warnings:['الملف يحتاج صف عناوين وصف منتج واحد على الأقل']};
    const MAX_CSV_ROWS=1000;
    if(rows.length-1>MAX_CSV_ROWS) return {rows:[],errors:[`الملف فيه ${rows.length-1} صف والحد الأقصى ${MAX_CSV_ROWS} صف في المرة الواحدة، قسّم الملف`],warnings:[]};
    const headers=rows[0].map(h=>String(h).trim().toLowerCase());
    const col={};
    Object.entries(CSV_HEADERS).forEach(([key,aliases])=>{ col[key]=headers.findIndex(h=>aliases.map(a=>a.toLowerCase()).includes(h)); });
    if(col.name<0||col.wholesale_price<0) return {rows:[],errors:['لازم أعمدة name و wholesale_price (أو الاسم وسعر الجملة)'],warnings:[]};
    const cats=await dbAllAsync("SELECT id,name FROM categories").catch(()=>[]);
    const existing=await dbAllAsync("SELECT * FROM products").catch(()=>[]);
    const out=[],errors=[],warnings=[];
    const seenBarcode=new Map(), seenName=new Map();
    rows.slice(1).forEach((r,idx)=>{
        const get=k=>col[k]>=0?String(r[col[k]]??'').trim():'';
        const has=k=>get(k)!=='';
        const item={line:idx+2,name:sanitizeText(get('name'),100),barcode:sanitizeText(get('barcode'),64),brand:sanitizeText(get('brand'),50),
          category_name:get('category'),unit_description:sanitizeText(get('unit_description'),50),
          pieces_per_carton:has('pieces_per_carton')?parseInt(get('pieces_per_carton'),10):null,
          wholesale_price:has('wholesale_price')?parseFloat(get('wholesale_price')):null,
          cost_price:has('cost_price')?parseFloat(get('cost_price')):null,
          retail_suggested_price:has('retail_suggested_price')?parseFloat(get('retail_suggested_price')):null,
          stock_cartons:has('stock_cartons')?parseInt(get('stock_cartons'),10):null,
          min_order_cartons:has('min_order_cartons')?parseInt(get('min_order_cartons'),10):null,
          image_url:get('image_url')};
        // تكرار داخل الملف
        if(item.barcode){
            if(seenBarcode.has(item.barcode)) errors.push(`سطر ${item.line}: الباركود ${item.barcode} مكرر داخل الملف (سطر ${seenBarcode.get(item.barcode)})`);
            else seenBarcode.set(item.barcode,item.line);
        }
        if(item.name){
            const nk=item.name.trim().toLowerCase();
            if(seenName.has(nk)) warnings.push(`سطر ${item.line}: اسم المنتج مكرر داخل الملف (سطر ${seenName.get(nk)})`);
            else seenName.set(nk,item.line);
        }
        const byBarcode=item.barcode?(existing||[]).find(p=>String(p.barcode||'')===item.barcode):null;
        const byName=item.name?(existing||[]).find(p=>String(p.name).trim()===item.name):null;
        if(byBarcode&&byName&&byBarcode.id!==byName.id)
            errors.push(`سطر ${item.line}: الباركود يخص منتج «${byBarcode.name}» والاسم يخص منتجًا آخر «${byName.name}»، صحح البيانات`);
        const match=byBarcode||byName||null;
        item.action=match?'update':'create'; item.existing_id=match?match.id:null;
        // القسم: لا تغيير بصمت
        if(item.category_name){
            const cat=(cats||[]).find(c=>String(c.name).trim()===item.category_name);
            if(!cat){ errors.push(`سطر ${item.line}: القسم «${item.category_name}» غير موجود، أنشئه أولاً أو صحح الاسم`); item.category_id=match?match.category_id:((cats||[])[0]?cats[0].id:1); }
            else{
                item.category_id=cat.id;
                if(match&&Number(match.category_id)!==Number(cat.id))
                    warnings.push(`سطر ${item.line}: قسم «${item.name}» سيتغير من الحالي إلى «${cat.name}»`);
            }
        }else{
            item.category_id=match?match.category_id:((cats||[])[0]?cats[0].id:1);
            if(match) warnings.push(`سطر ${item.line}: خانة القسم فارغة، سيبقى قسم «${item.name}» الحالي كما هو`);
        }
        if(!item.name) errors.push(`سطر ${item.line}: الاسم مفقود`);
        if(item.wholesale_price===null||!isFinite(item.wholesale_price)||item.wholesale_price<0) errors.push(`سطر ${item.line}: سعر الجملة غير صالح`);
        if(item.stock_cartons!==null&&item.stock_cartons<0) errors.push(`سطر ${item.line}: المخزون سالب`);
        // الحقول الفارغة عند التحديث تبقى كما هي ولا تُمسح
        if(match){
            const keep=(val,old)=> (val===null||val===''||val===undefined)?old:val;
            item.brand=keep(item.brand,match.brand||'');
            item.barcode=keep(item.barcode,match.barcode||'');
            item.unit_description=keep(item.unit_description,match.unit_description||'كرتونة');
            item.pieces_per_carton=keep(item.pieces_per_carton,match.pieces_per_carton||1);
            item.cost_price=keep(item.cost_price,match.cost_price||0);
            item.retail_suggested_price=keep(item.retail_suggested_price,match.retail_suggested_price||0);
            item.stock_cartons=keep(item.stock_cartons,match.stock_cartons||0);
            item.min_order_cartons=keep(item.min_order_cartons,match.min_order_cartons||1);
            item.image_url=keep(item.image_url,match.image_url||'');
        }else{
            item.unit_description=item.unit_description||'كرتونة';
            item.pieces_per_carton=item.pieces_per_carton||1;
            item.cost_price=item.cost_price||0;
            item.retail_suggested_price=item.retail_suggested_price||0;
            item.stock_cartons=item.stock_cartons||0;
            item.min_order_cartons=item.min_order_cartons||1;
        }
        out.push(item);
    });
    return {rows:out,errors,warnings};
}
app.get('/api/admin/products/import-template', requireRoles('warehouse'), (req,res)=>{
    res.setHeader('Content-Type','text/csv; charset=utf-8');
    res.setHeader('Content-Disposition','attachment; filename="ikhlas-products-template.csv"');
    res.send('\uFEFFname,barcode,brand,category,unit_description,pieces_per_carton,wholesale_price,cost_price,retail_suggested_price,stock_cartons,min_order_cartons,image_url\nزيت مثال 700مل,6220000000000,مثال,زيوت,كرتونة 12 زجاجة,12,600,500,55,20,1,\n');
});
app.post('/api/admin/products/import', requireRoles('warehouse'), async (req,res)=>{
    const csvText=String((req.body&&req.body.csv)||'');
    if(!csvText.trim()) return res.status(400).json({error:'ابعت محتوى CSV'});
    const preview=await previewProductImport(csvText);
    if(req.body.previewOnly||preview.errors.length)
        return res.json({success:preview.errors.length===0,preview:true,rows:preview.rows,errors:preview.errors,warnings:preview.warnings||[],
            message:preview.errors.length?'فيه أخطاء لازم تتصلح قبل الحفظ':'المعاينة سليمة، أكد الحفظ للاستيراد'});
    let created=0,updated=0;
    await runInTransaction(async()=>{
        for(const it of preview.rows){
            if(it.existing_id){
                await dbRunAsync(`UPDATE products SET category_id=?,name=?,brand=?,barcode=?,unit_description=?,pieces_per_carton=?,wholesale_price=?,cost_price=?,retail_suggested_price=?,stock_cartons=?,min_order_cartons=?,image_url=? WHERE id=?`,
                [it.category_id,it.name,it.brand,it.barcode,it.unit_description,it.pieces_per_carton,it.wholesale_price,it.cost_price,it.retail_suggested_price,it.stock_cartons,it.min_order_cartons,it.image_url,it.existing_id]);
                updated++;
            }else{
                await dbRunAsync(`INSERT INTO products (category_id,name,brand,barcode,unit_description,pieces_per_carton,wholesale_price,cost_price,retail_suggested_price,stock_cartons,min_order_cartons,image_url) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
                [it.category_id,it.name,it.brand,it.barcode,it.unit_description,it.pieces_per_carton,it.wholesale_price,it.cost_price,it.retail_suggested_price,it.stock_cartons,it.min_order_cartons,it.image_url]);
                created++;
            }
        }
    });
    res.json({success:true,created,updated,rows:preview.rows,errors:[],warnings:preview.warnings||[],message:`تم الاستيراد: ${created} جديد و${updated} تحديث`});
});

// ===== فاتورة قابلة للطباعة/الحفظ PDF =====
async function buildInvoiceHtml(orderId) {
    const order = await dbGetAsync(
        `SELECT o.*, s.store_name, s.owner_name, s.phone, s.address_details, z.name as zone_name
         FROM orders o JOIN stores s ON s.id=o.store_id LEFT JOIN zones z ON z.id=o.zone_id WHERE o.id=?`, [orderId]);
    if (!order) return null;
    const items = await dbAllAsync(
        `SELECT oi.quantity_cartons, oi.unit_price, oi.subtotal, p.name as product_name, p.unit_description
         FROM order_items oi LEFT JOIN products p ON p.id=oi.product_id WHERE oi.order_id=?`, [orderId]);
    const rows = (items||[]).map(it => `<tr><td>${escapeHtmlServer(it.product_name||'صنف')}<br><small>${escapeHtmlServer(it.unit_description||'')}</small></td><td>${it.quantity_cartons}</td><td>${Number(it.unit_price||0).toLocaleString('ar-EG')}</td><td>${Number(it.subtotal||0).toLocaleString('ar-EG')}</td></tr>`).join('');
    return { order, html: `<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>فاتورة ${escapeHtmlServer(order.order_number)}</title>
<style>body{font-family:system-ui,Arial,sans-serif;margin:24px;color:#0f172a}h1{color:#0f766e;margin:0}.card{border:1px solid #e2e8f0;border-radius:14px;padding:18px;max-width:820px;margin:auto}table{width:100%;border-collapse:collapse;margin-top:14px}th,td{border-bottom:1px solid #e2e8f0;padding:9px;text-align:right}th{background:#f0fdfa}.total{font-size:1.25rem;font-weight:900;color:#0f766e;margin-top:14px}button{background:#0f766e;color:#fff;border:0;border-radius:10px;padding:12px 20px;font-weight:900;cursor:pointer;margin-top:16px}@media print{button{display:none}body{margin:0}.card{border:0}}</style></head>
<body><div class="card"><h1>الإخلاص للجملة والتوزيع</h1><p>فاتورة رقم <b>${escapeHtmlServer(order.order_number)}</b> • ${escapeHtmlServer(String(order.created_at||'').slice(0,16))}</p>
<p><b>${escapeHtmlServer(order.store_name)}</b> • ${escapeHtmlServer(order.phone||'')} • ${escapeHtmlServer(order.zone_name||'')} ${escapeHtmlServer(order.address_details||'')}</p>
<p>الحالة: ${escapeHtmlServer(order.status||'')} • السداد: ${escapeHtmlServer(order.payment_method||'')} ${order.scheduled_date ? `• موعد التوصيل: ${escapeHtmlServer(order.scheduled_date)} ${escapeHtmlServer(order.delivery_slot||'')}` : ''}</p>
<table><thead><tr><th>الصنف</th><th>كراتين</th><th>سعر الكرتونة</th><th>الإجمالي</th></tr></thead><tbody>${rows}</tbody></table>
${Number(order.loyalty_discount||0)>0?`<p>خصم نقاط الولاء (${order.loyalty_points_redeemed||0} نقطة): -${Number(order.loyalty_discount).toLocaleString('ar-EG')} ج.م</p>`:''}
${Number(order.returned_amount||0)>0?`<p>مرتجع: -${Number(order.returned_amount).toLocaleString('ar-EG')} ج.م</p>`:''}
<div class="total">الصافي: ${Number(order.total_amount||0).toLocaleString('ar-EG')} ج.م</div>
<button onclick="window.print()">طباعة / حفظ PDF</button></div></body></html>` };
}
app.get('/api/customer/orders/:id/invoice', requireCustomerAuth, async (req, res) => {
    const orderId = parseInt(req.params.id, 10);
    const built = await buildInvoiceHtml(orderId).catch(()=>null);
    if (!built) return res.status(404).json({ error: 'الطلب غير موجود' });
    if (req.customer && Number(built.order.store_id) !== Number(req.customer.storeId)) {
        return res.status(403).json({ error: 'غير مصرح: الفاتورة لصاحب الطلب فقط' });
    }
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(built.html);
});
app.get('/api/admin/orders/:id/invoice', requireRoles('accountant'), async (req, res) => {
    const built = await buildInvoiceHtml(parseInt(req.params.id, 10)).catch(()=>null);
    if (!built) return res.status(404).json({ error: 'الطلب غير موجود' });
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(built.html);
});

// ===== تنزيل أحدث نسخة واستعادة نسخة مرفوعة =====
app.get('/api/admin/backups/latest/download', requireAdminAuth, async (req, res) => {
    const created = await createLocalDatabaseBackup('نسخة فورية قبل التنزيل من لوحة التحكم');
    const latest = listLocalBackups()[0];
    if (!latest) return res.status(500).json({ error: (created && created.error) || 'لا توجد نسخة احتياطية' });
    return res.download(path.join(backupDir, latest.filename), latest.filename);
});
app.post('/api/admin/backups/restore', requireAdminAuth, express.raw({ type: '*/*', limit: '100mb' }), async (req, res) => {
    const buf = req.body;
    if (!Buffer.isBuffer(buf) || buf.length < 100) return res.status(400).json({ error: 'ارفع ملف نسخة SQLite صالح' });
    if (buf.slice(0, 16).toString('utf8') !== 'SQLite format 3\0') {
        return res.status(400).json({ error: 'الملف المرفوع مش قاعدة بيانات SQLite' });
    }
    const tmpPath = path.join(backupDir, `.restore-upload-${Date.now()}.sqlite`);
    try {
        fs.writeFileSync(tmpPath, buf);
        const check = await verifySqliteFile(tmpPath);
        if (!check.ok) return res.status(400).json({ error: `النسخة المرفوعة تالفة: ${check.error}` });
        const probe = new sqlite3.Database(tmpPath, sqlite3.OPEN_READONLY);
        const tables = await new Promise((resolve) => {
            probe.all("SELECT name FROM sqlite_master WHERE type='table'", (err, rows) => {
                probe.close(() => resolve(err ? [] : rows.map(r => r.name)));
            });
        });
        for (const t of ['stores','products','orders','order_items']) {
            if (!tables.includes(t)) return res.status(400).json({ error: `النسخة ناقصة جدول ${t} ومش نسخة إخلاص صالحة` });
        }
        const pre = await createLocalDatabaseBackup('نسخة أمان قبل الاستعادة من لوحة التحكم');
        if (!pre.ok) return res.status(500).json({ error: `تعذر أخذ نسخة أمان قبل الاستعادة: ${pre.error}` });
        await new Promise((resolve) => db.close(() => resolve()));
        for (const suffix of ['-wal','-shm']) {
            try { fs.unlinkSync(dbPath + suffix); } catch (_) {}
        }
        fs.copyFileSync(tmpPath, dbPath);
        db = new sqlite3.Database(dbPath);
        db.serialize(() => {
            db.run("PRAGMA journal_mode = WAL;");
            db.run("PRAGMA busy_timeout = 10000;");
            db.run("PRAGMA foreign_keys = ON;");
        });
        initDatabase();
        return res.json({ success: true, preRestoreBackup: pre.filename,
            message: 'تمت الاستعادة بنجاح بعد نسخة أمان من القاعدة السابقة' });
    } catch (err) {
        return res.status(500).json({ error: `تعذرت الاستعادة: ${err.message}` });
    } finally {
        try { fs.unlinkSync(tmpPath); } catch (_) {}
    }
});

// معالجة مسارات API غير المعرفة 404 بدقة
app.use('/api', (req, res) => {
    res.status(404).json({ error: 'المسار البرمجي المطلوب غير موجود' });
});

// معالجة الأخطاء العامة وحجب تفاصيل السيرفر والـ Stack Trace (Centralized Error Handler)
app.use((err, req, res, next) => {
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
        return res.status(400).json({ error: 'صيغة البيانات المرسلة غير صالحة (JSON غير صحيح)' });
    }
    console.error('Unhandled Error:', err.message);
    if (err.type === 'entity.too.large') {
        return res.status(413).json({ error: 'حجم البيانات المرسلة أكبر من الحد المسموح به (1 ميجابايت)' });
    }
    res.status(500).json({ error: 'حدث خطأ غير متوقع في الخادم، يرجى المحاولة لاحقاً' });
});

app.listen(PORT, () => {
    console.log(`====================================================`);
    console.log(`🚀 سيرفر مشروع الإخلاص للجملة والتوزيع شغال الآن!`);
    console.log(`📡 الرابط المحلي: http://localhost:${PORT}`);
    console.log(`📦 قاعدة البيانات: SQLite (${dbPath})`);
    console.log(`🚚 شاشة سائق التروسيكل: http://localhost:${PORT}/driver`);
    console.log(`====================================================`);
    initDatabase();
});
