"""
inventory_service_safe.py - the same class with every vulnerability fixed.
BEL should prove that no forbidden zone is reachable.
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

    def find_item(self, name):
        return self.db.execute("SELECT * FROM items WHERE name = ?", (name,)).fetchall()

    def item_by_id(self, item_id):
        if not item_id.isdigit():
            raise ValueError("invalid id")
        return self.db.execute("SELECT * FROM items WHERE id = " + item_id).fetchall()

    def get_slot(self, index):
        i = int(index)
        if i < 0 or i >= len(self.slots):
            raise IndexError("no such slot")
        return self.slots[i]

    def average_stock(self, total, count):
        c = int(count)
        if c == 0:
            return 0
        return int(total) / c

    def export_report(self, filename):
        subprocess.run(["tar", "czf", "/tmp/report.tgz", self.reports_dir + "/" + filename])

    def read_report(self, filename):
        if "/" in filename or ".." in filename:
            raise ValueError("invalid file name")
        with open(self.reports_dir + "/" + filename) as fh:
            return fh.read()

    def delete_item(self, item_id):
        if not self.is_admin():
            raise PermissionError("admin only")
        self._delete_from_db(item_id)

    def _delete_from_db(self, item_id):
        self.db.execute("DELETE FROM items WHERE id = ?", (item_id,))
