"""Registro de seguridad y límite de intentos de inicio de sesión del laboratorio."""
import json
import logging
import math
import sqlite3
import time
from datetime import datetime, timezone
from uuid import uuid4

from flask import g, request, session

LOGIN_LIMIT = 5
LOGIN_WINDOW_SECONDS = 60
logger = logging.getLogger("dauto.security")


def configure_security_log(path):
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        logger.addHandler(logging.FileHandler(path, encoding="utf-8", delay=True))


def ensure_login_limits(path):
    db = sqlite3.connect(path)
    try:
        with db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS login_limits (
                    source_ip TEXT PRIMARY KEY,
                    window_end REAL NOT NULL,
                    attempts INTEGER NOT NULL
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_login_limits_window_end
                ON login_limits (window_end)
            """)
    finally:
        db.close()


def claim_login_attempt(db, source_ip):
    """Devuelve cero si se admitió el intento, o segundos para reintentar."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        now = time.time()
        db.execute("DELETE FROM login_limits WHERE window_end <= ?", (now,))
        current = db.execute(
            "SELECT window_end, attempts FROM login_limits WHERE source_ip = ?",
            (source_ip,),
        ).fetchone()
        if current is None:
            db.execute(
                "INSERT INTO login_limits (source_ip, window_end, attempts) VALUES (?, ?, 1)",
                (source_ip, now + LOGIN_WINDOW_SECONDS),
            )
            return 0
        window_end, attempts = current
        if attempts >= LOGIN_LIMIT:
            return math.ceil(window_end - now)
        db.execute("UPDATE login_limits SET attempts = attempts + 1 WHERE source_ip = ?",
                   (source_ip,))
    return 0


def record_event(event, status):
    if "security_request_id" not in g:
        g.security_request_id = uuid4().hex
    logger.info(json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "status": status,
        "request_id": g.security_request_id,
        "actor_id": session.get("user_id"),
        "source_ip": request.remote_addr,
        "method": request.method,
        "route": request.url_rule.rule if request.url_rule else None,
    }, separators=(",", ":")))
