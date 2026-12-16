from __future__ import annotations

import json
from typing import Any, Iterator

import psycopg

from app.storage.db import get_connection

_MAX_PAYLOAD = 7000
_MAX_TEXT = 1200


def channel_for(db_schema: str) -> str:
    if not db_schema.replace("_", "").isalnum():
        raise ValueError(f"Nom de schéma invalide : {db_schema}")
    return f"soc_events_{db_schema}"


def _shorten(value: Any, limit: int = _MAX_TEXT) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"…[tronqué, {len(value)} caractères]"
    return value


def _fit(event: dict) -> str:
    payload = json.dumps(event, ensure_ascii=False, default=str)
    if len(payload.encode("utf-8")) <= _MAX_PAYLOAD:
        return payload

    trimmed = dict(event)
    for key in ("observation", "thought", "rationale"):
        if key in trimmed:
            trimmed[key] = _shorten(trimmed[key], 400)
    if isinstance(trimmed.get("open_questions"), list):
        trimmed["open_questions"] = trimmed["open_questions"][:3]
    trimmed["truncated"] = True

    payload = json.dumps(trimmed, ensure_ascii=False, default=str)
    if len(payload.encode("utf-8")) <= _MAX_PAYLOAD:
        return payload

    return json.dumps(
        {
            "type": trimmed.get("type"),
            "case_id": trimmed.get("case_id"),
            "n": trimmed.get("n"),
            "run_id": trimmed.get("run_id"),
            "truncated": True,
        },
        ensure_ascii=False,
    )


def publish(db_schema: str, event: dict) -> None:
    try:
        payload = _fit(event)
        with get_connection() as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_notify(%s, %s)", (channel_for(db_schema), payload)
                )
    except Exception as exc:
        print(f"  [warn] publication d'événement échouée (non bloquant) : {exc}")


def listen(db_schema: str, timeout: float = 20.0) -> Iterator[dict | None]:
    conn: psycopg.Connection = get_connection()
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(f'LISTEN "{channel_for(db_schema)}"')

        while True:
            recu = False
            for notification in conn.notifies(timeout=timeout, stop_after=1):
                recu = True
                try:
                    yield json.loads(notification.payload)
                except json.JSONDecodeError:
                    continue
            if not recu:
                yield None
    finally:
        conn.close()


async def listen_async(db_schema: str, timeout: float = 15.0):
    import asyncio
    import threading

    file: asyncio.Queue = asyncio.Queue()
    boucle = asyncio.get_running_loop()
    arret = threading.Event()

    def pompe() -> None:
        silence = 0.0
        for evenement in listen(db_schema, timeout=1.0):
            if arret.is_set():
                break
            if evenement is None:
                silence += 1.0
                if silence < timeout:
                    continue
                silence = 0.0
            else:
                silence = 0.0
            try:
                boucle.call_soon_threadsafe(file.put_nowait, evenement)
            except RuntimeError:
                break

    thread = threading.Thread(target=pompe, name=f"listen-{db_schema}", daemon=True)
    thread.start()
    try:
        while True:
            yield await file.get()
    finally:
        arret.set()
