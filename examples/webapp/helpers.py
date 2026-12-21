# Only for testing BEL: do not use this code in production.
from flask import session


def build_backup_cmd(target):
    return "tar czf /tmp/backup.tgz " + target


def current_role():
    return session.get("role")


def is_admin():
    return current_role() == "admin"
