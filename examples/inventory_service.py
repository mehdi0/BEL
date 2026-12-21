"""
inventory_service.py - test class with INTENTIONAL vulnerabilities.
Only for testing BEL: do not use this code in production.
"""
import os
import sqlite3
import subprocess


class InventoryService:

    def __init__(self, db_path, current_user):
        self.db = sqlite3.connect(db_path)
        self.current_user = current_user
        self.slots = [0] * 10
        self.reports_dir = "/var/reports"

    def is_admin(self):
        return self.current_user == "admin"

    # CWE-89: SQL injection through concatenation
    def find_item(self, name):
        query = "SELECT * FROM items WHERE name = '" + name + "'"
        return self.db.execute(query).fetchall()

    # SAFE: parameterised query
    def find_item_safe(self, name):
        return self.db.execute("SELECT * FROM items WHERE name = ?", (name,)).fetchall()

    # SAFE: the input is validated (digits only) before concatenation
    def item_by_id(self, item_id):
        if not item_id.isdigit():
            raise ValueError("invalid id")
        return self.db.execute("SELECT * FROM items WHERE id = " + item_id).fetchall()

    # CWE-129: wrong check (> instead of >=) and negative indexes not handled
    def get_slot(self, index):
        i = int(index)
        if i > len(self.slots):
            raise IndexError("no such slot")
        return self.slots[i]

    # CWE-369: division by zero
    def average_stock(self, total, count):
        return int(total) / int(count)

    # CWE-78: command injection
    def export_report(self, filename):
        os.system("tar czf /tmp/report.tgz " + self.reports_dir + "/" + filename)

    # SAFE: arguments as a list, no shell
    def export_report_safe(self, filename):
        subprocess.run(["tar", "czf", "/tmp/report.tgz", self.reports_dir + "/" + filename])

    # CWE-22: path traversal
    def read_report(self, filename):
        with open(self.reports_dir + "/" + filename) as fh:
            return fh.read()

    # CWE-862: deletion without an authorization check
    def delete_item(self, item_id):
        self._delete_from_db(item_id)

    # SAFE: authorization checked before the sensitive operation
    def delete_item_safe(self, item_id):
        if not self.is_admin():
            raise PermissionError("admin only")
        self._delete_from_db(item_id)

    def _delete_from_db(self, item_id):
        self.db.execute("DELETE FROM items WHERE id = ?", (item_id,))
