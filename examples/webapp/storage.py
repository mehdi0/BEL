# Only for testing BEL: do not use this code in production.
import sqlite3


class Storage:
    def __init__(self, path):
        self.db = sqlite3.connect(path)

    def find_products(self, term):
        q = "SELECT * FROM products WHERE name LIKE '%" + term + "%'"
        return self.db.execute(q).fetchall()

    def product_by_id(self, pid):
        return self.db.execute("SELECT * FROM products WHERE id = " + pid).fetchall()

    def delete_user(self, uid):
        self.db.execute("DELETE FROM users WHERE id = ?", (uid,))
        self.db.commit()

    def set_role(self, uid, role):
        self.db.execute("UPDATE users SET role = ? WHERE id = ?", (role, uid))
