-- ==========================================================
-- مشروع الإخلاص للجملة والتوزيع B2B - كفر حمزة / الخانكة
-- Database Schema (SQLite / PostgreSQL Compatible)
-- ==========================================================

-- 1. جدول المناطق والقرى المستهدفة للتوزيع
CREATE TABLE IF NOT EXISTS zones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    governorate TEXT DEFAULT 'القليوبية',
    district TEXT DEFAULT 'الخانكة',
    delivery_fee REAL DEFAULT 0,
    is_active INTEGER DEFAULT 1
);

-- 2. جدول تصنيفات السلع والبضاعة
CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    icon TEXT,
    display_order INTEGER DEFAULT 0
);

-- 3. جدول كتالوج المنتجات والكراتين في المخزن
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER REFERENCES categories(id),
    name TEXT NOT NULL,
    brand TEXT,
    barcode TEXT DEFAULT '',
    unit_description TEXT NOT NULL,          -- مثال: كرتونة 12 زجاجة، باكتة 10 كيس
    pieces_per_carton INTEGER DEFAULT 1,     -- عدد القطع داخل الكرتونة
    cost_price REAL DEFAULT 0.0,             -- سعر تكلفة الشراء على المخزن (لحساب الأرباح)
    wholesale_price REAL NOT NULL,           -- سعر بيع الجملة للكرتونة
    retail_suggested_price REAL,             -- سعر البيع المقترح للمستهلك للقطعة
    stock_cartons INTEGER DEFAULT 0,         -- رصيد المخزن الفعلي بالكرتونة
    min_order_cartons INTEGER DEFAULT 1,     -- أقل كمية طلب للصنف
    image_url TEXT,
    units_json TEXT DEFAULT '[]',
    is_available INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 4. جدول محلات البقالة والسوبرماركت (العملاء)
CREATE TABLE IF NOT EXISTS stores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    store_name TEXT NOT NULL,
    owner_name TEXT NOT NULL,
    phone TEXT UNIQUE NOT NULL,
    zone_id INTEGER REFERENCES zones(id),
    address_details TEXT,
    landmark TEXT,                           -- علامة مميزة بجوار المحل
    credit_limit REAL DEFAULT 0.0,             -- حد الشراء الآجل المعتمد (افتراضياً 0.0 ج.م حتى يحدده المدير)
    current_debt REAL DEFAULT 0.0,           -- المديونية الحالية غير المسددة
    wallet_balance REAL DEFAULT 0.0,         -- رصيد المحفظة المتاح
    monthly_target_cartons INTEGER DEFAULT 0,-- تارجت البونص الأسبوعي/الشهري بالكرتونة
    achieved_target_cartons INTEGER DEFAULT 0,-- الكراتين المنجزة فعلياً
    target_bonus_description TEXT DEFAULT '',
    is_verified INTEGER DEFAULT 1,
    pin_hash TEXT DEFAULT '',
    lat REAL,
    lng REAL,
    credit_due_date TEXT,
    loyalty_points INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 5. جدول طلبيات الجملة
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_number TEXT UNIQUE NOT NULL,
    store_id INTEGER REFERENCES stores(id),
    zone_id INTEGER REFERENCES zones(id),
    total_amount REAL NOT NULL,
    total_cartons INTEGER DEFAULT 0,
    total_cost REAL DEFAULT 0.0,             -- إجمالي تكلفة البضاعة المباعة بالفاتورة
    net_profit REAL DEFAULT 0.0,             -- صافي ربح الفاتورة المحقق للمخزن
    returned_amount REAL DEFAULT 0.0,        -- إجمالي المرتجعات المخصومة على باب المحل
    driver_id INTEGER DEFAULT 1,             -- معرف سائق التروسيكل
    tricycle_run_id INTEGER REFERENCES tricycle_runs(id), -- معرف يومية التوزيع
    status TEXT DEFAULT 'قيد التجهيز',       -- قيد التجهيز، خرج للتوصيل بالتروسيكل، تم التسليم بالكامل، تم التسليم مع مرتجع جزئي، ملغي
    payment_method TEXT DEFAULT 'كاش عند الاستلام',
    delivery_slot TEXT,                      -- الفترة المسائية، الفترة الصباحية
    driver_notes TEXT,
    delivered_at DATETIME,
    rating INTEGER,
    rating_note TEXT DEFAULT '',
    rated_at DATETIME,
    scheduled_date TEXT,
    loyalty_points_redeemed INTEGER DEFAULT 0,
    loyalty_discount REAL DEFAULT 0,
    loyalty_points_earned INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 6. تفاصيل أصناف الطلبية (الأصناف داخل الفاتورة)
CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER REFERENCES orders(id),
    product_id INTEGER REFERENCES products(id),
    quantity_cartons INTEGER NOT NULL,
    unit_price REAL NOT NULL,                -- سعر البيع التاريخي للكرتونة وقت الطلب
    unit_cost REAL DEFAULT 0.0,              -- سعر تكلفة الشراء وقت الفاتورة
    subtotal REAL NOT NULL
);

-- 7. جدول المرتجعات الفورية على باب المحل (Doorstep Returns)
CREATE TABLE IF NOT EXISTS order_returns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER REFERENCES orders(id),
    product_id INTEGER REFERENCES products(id),
    returned_cartons INTEGER NOT NULL,
    original_unit_price REAL NOT NULL,       -- سعر الكرتونة في الفاتورة نفسها وليس السعر الجديد
    refund_total REAL NOT NULL,              -- إجمالي المبلغ المخصوم من كاش الفاتورة
    return_reason TEXT DEFAULT 'تلف بالعبوة', -- تلف، خطأ بالطلب، رفض الاستلام
    driver_id INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 8. جدول خطوط سير التروسيكل والتحصيل اليومي والـ GPS
CREATE TABLE IF NOT EXISTS tricycle_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_date DATE DEFAULT CURRENT_DATE,
    driver_name TEXT NOT NULL,
    vehicle_name TEXT DEFAULT 'تروسيكل 1',
    zone_name TEXT NOT NULL,
    total_orders INTEGER DEFAULT 0,
    total_cash_expected REAL DEFAULT 0,
    total_cash_collected REAL DEFAULT 0,
    current_lat REAL DEFAULT 30.2241,        -- إحداثيات GPS المباشرة (كفر حمزة)
    current_lng REAL DEFAULT 31.3642,
    last_gps_update DATETIME,
    status TEXT DEFAULT 'جاري التوزيع',      -- جاري التوزيع، تم تقفيل اليومية
    opened_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    closed_at DATETIME,
    closing_notes TEXT
);

-- 9. جدول كوبونات الخصم المدارة من السيرفر
CREATE TABLE IF NOT EXISTS coupons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    discount_amount REAL NOT NULL,
    discount_type TEXT DEFAULT 'fixed',      -- fixed (مبلغ ثابت) أو percent (نسبة مئوية)
    min_order_amount REAL DEFAULT 1500,
    description TEXT,
    is_active INTEGER DEFAULT 1,
    expires_at DATE
);

-- 9. جدول العروض الترويجية والخصومات الأسبوعية
CREATE TABLE IF NOT EXISTS offers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    subtitle TEXT,
    discount_text TEXT,
    category_name TEXT,
    banner_color TEXT DEFAULT '#1E3A8A',
    is_active INTEGER DEFAULT 1,
    ends_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 10. جدول الشكاوى والاقتراحات
CREATE TABLE IF NOT EXISTS complaints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    store_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT DEFAULT 'قيد المراجعة',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 11. جدول سجل حركات المحفظة (كاش باك، شحن، خصم فواتير)
CREATE TABLE IF NOT EXISTS wallet_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    store_id INTEGER REFERENCES stores(id),
    type TEXT NOT NULL,                      -- إيداع كاش باك، شحن رصيد، سداد فاتورة
    amount REAL NOT NULL,
    description TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ==========================================================
-- 12. الفهارس الذكية لتحمل ملايين الحركات والاستعلامات اللحظية
-- ==========================================================
CREATE INDEX IF NOT EXISTS idx_orders_store_id ON orders(store_id);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_created_at ON orders(created_at);
CREATE INDEX IF NOT EXISTS idx_order_items_order_id ON order_items(order_id);
CREATE INDEX IF NOT EXISTS idx_order_items_product_id ON order_items(product_id);
CREATE INDEX IF NOT EXISTS idx_order_returns_order_id ON order_returns(order_id);
CREATE INDEX IF NOT EXISTS idx_order_returns_product_id ON order_returns(product_id);
CREATE INDEX IF NOT EXISTS idx_stores_phone ON stores(phone);
CREATE INDEX IF NOT EXISTS idx_coupons_code ON coupons(code);
CREATE INDEX IF NOT EXISTS idx_wallet_tx_store_id ON wallet_transactions(store_id);
CREATE INDEX IF NOT EXISTS idx_products_cat_available ON products(category_id, is_available);

-- 13. جدول رموز التحقق المؤقتة لدخول التجار عبر واتساب (تخزين مشفر HMAC فقط)
CREATE TABLE IF NOT EXISTS customer_otps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    phone TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER DEFAULT 0,
    consumed INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 13. سجل تتبع حالات الطلب وإشعارات التاجر
CREATE TABLE IF NOT EXISTS order_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL REFERENCES orders(id),
    status TEXT NOT NULL,
    note TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_order_status_history_order ON order_status_history(order_id);

CREATE INDEX IF NOT EXISTS idx_customer_otps_phone ON customer_otps(phone);

-- 14. أسعار خاصة لكل تاجر
CREATE TABLE IF NOT EXISTS merchant_prices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    store_id INTEGER NOT NULL REFERENCES stores(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    price REAL NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(store_id, product_id)
);
CREATE INDEX IF NOT EXISTS idx_merchant_prices_store ON merchant_prices(store_id);

-- 15. سجل نقاط الولاء
CREATE TABLE IF NOT EXISTS loyalty_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    store_id INTEGER NOT NULL REFERENCES stores(id),
    order_id INTEGER REFERENCES orders(id),
    type TEXT NOT NULL,
    points INTEGER NOT NULL,
    balance_after INTEGER,
    description TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_loyalty_tx_store ON loyalty_transactions(store_id);

-- 16. إشعارات واتساب المعلقة/المرسلة
CREATE TABLE IF NOT EXISTS whatsapp_notifications (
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
);

-- 17. مواقع السائق اللحظية المرتبطة بالطلبات الخارجة
CREATE TABLE IF NOT EXISTS driver_locations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    driver_key TEXT NOT NULL,
    driver_name TEXT DEFAULT '',
    order_id INTEGER REFERENCES orders(id),
    lat REAL NOT NULL,
    lng REAL NOT NULL,
    speed REAL DEFAULT 0,
    heading REAL DEFAULT 0,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_driver_locations_order ON driver_locations(order_id, updated_at);
