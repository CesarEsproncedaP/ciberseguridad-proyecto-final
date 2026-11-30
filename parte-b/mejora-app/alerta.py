"""Emite una alerta por origen con eventos recientes de Flask."""
import argparse
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

DEFAULT_LOG = Path(__file__).resolve().parents[2] / "security-events.jsonl"
SIGNALS = {"LOGIN_FAIL", "AUTH_REQUIRED", "ACCESS_DENIED", "LOGIN_RATE_LIMITED"}


def scan(path, now, window_minutes):
    cutoff = now - timedelta(minutes=window_minutes)
    counts = Counter()
    malformed = 0
    with path.open(encoding="utf-8", errors="replace") as log:
        for line in log:
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("se esperaba un objeto JSON")
                timestamp = datetime.fromisoformat(record["timestamp"])
                if timestamp.tzinfo is None:
                    raise ValueError("fecha sin zona horaria")
                event = record["event"]
                source = record.get("source_ip") or "unknown"
                if not isinstance(source, str) or not isinstance(event, str):
                    raise ValueError("evento u origen inválidos")
            except (KeyError, TypeError, ValueError):
                malformed += 1
                continue
            if cutoff <= timestamp <= now and event in SIGNALS:
                counts[source] += 1
    return counts, malformed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG)
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--threshold", type=int, default=3)
    args = parser.parse_args(argv)
    if not 1 <= args.window_minutes <= 1440 or args.threshold < 1:
        parser.error("la ventana debe ser de 1 a 1440 minutos y el umbral positivo")

    now = datetime.now(timezone.utc)
    try:
        counts, malformed = scan(args.log, now, args.window_minutes)
    except OSError as error:
        print(f"No se pudo leer el registro: {error}", file=sys.stderr)
        return 2
    if malformed:
        print(f"Líneas inválidas omitidas: {malformed}", file=sys.stderr)

    alerts = 0
    for source, count in sorted(counts.items()):
        if count >= args.threshold:
            alerts += 1
            print(json.dumps({
                "event": "SECURITY_ALERT", "timestamp": now.isoformat(),
                "source_ip": source, "count": count,
                "window_minutes": args.window_minutes,
            }))
    if not alerts:
        print("Sin alertas en la ventana analizada.")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
