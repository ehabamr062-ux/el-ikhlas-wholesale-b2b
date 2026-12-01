const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database('./database/database.sqlite');
db.run("UPDATE stores SET owner_name = 'عمرو إيهاب سيد', store_name = 'سوبرماركت البركة', credit_limit = 4000.0, current_debt = 0.0, wallet_balance = 0.0 WHERE id = 1", (err) => {
    if (err) console.error(err);
    else console.log('Successfully updated store 1 to Amr Ehab!');
    db.close();
});
