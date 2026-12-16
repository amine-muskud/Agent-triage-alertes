from __future__ import annotations

import json

import psycopg

from app.adapters.siem.base import NormalizedAlert
from app.core.registry import ClientConfig
from app.storage.db import get_connection
from app.storage.schema import create_client_schema


class AlertRepository:
    def __init__(self, client: ClientConfig) -> None:
        self._client = client
        self._schema = client.db_schema

    def _conn(self) -> psycopg.Connection:
        conn = get_connection()
        with conn.cursor() as cur:
            cur.execute(f'SET search_path TO "{self._schema}", public')
        return conn

    def ensure_schema(self) -> None:
        conn = get_connection()
        try:
            create_client_schema(conn, self._schema)
        finally:
            conn.close()

    def save_alert(self, alert: NormalizedAlert) -> bool:
        if alert.client_id != self._client.client_id:
            raise ValueError(
                f"Refus : alerte du client {alert.client_id} "
                f"dans le repository de {self._client.client_id}"
            )
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO alerts
                        (source_id, client_id, rule_name, severity,
                         alert_timestamp, entities, raw)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (source_id) DO NOTHING
                    """,
                    (
                        alert.source_id,
                        alert.client_id,
                        alert.rule_name,
                        alert.severity,
                        alert.timestamp,
                        json.dumps(alert.entities),
                        json.dumps(alert.raw, default=str),
                    ),
                )
                inserted = cur.rowcount > 0
            conn.commit()
            return inserted
        finally:
            conn.close()

    def count_alerts(self) -> int:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM alerts")
                return cur.fetchone()[0]
        finally:
            conn.close()

    def recent_alerts(self, limit: int = 20) -> list[dict]:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT source_id, rule_name, severity, alert_timestamp, entities
                    FROM alerts
                    ORDER BY alert_timestamp DESC
                    LIMIT %s
                    """,
                    (limit,),
                )
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            conn.close()

    def upsert_case(self, alert: NormalizedAlert, fingerprint: str) -> tuple[int, bool]:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id FROM cases
                    WHERE fingerprint = %s
                      AND status = 'pending'
                      AND last_seen >= %s - interval '60 minutes'
                    ORDER BY last_seen DESC
                    LIMIT 1
                    """,
                    (fingerprint, alert.timestamp),
                )
                row = cur.fetchone()

                if row:
                    case_id = row[0]
                    cur.execute(
                        """
                        UPDATE cases
                        SET occurrence_count = occurrence_count + 1,
                            last_seen = GREATEST(last_seen, %s)
                        WHERE id = %s
                        """,
                        (alert.timestamp, case_id),
                    )
                    is_new = False
                else:
                    cur.execute(
                        """
                        INSERT INTO cases
                            (client_id, fingerprint, rule_name, severity,
                             occurrence_count, first_seen, last_seen, status)
                        VALUES (%s, %s, %s, %s, 1, %s, %s, 'pending')
                        RETURNING id
                        """,
                        (
                            alert.client_id,
                            fingerprint,
                            alert.rule_name,
                            alert.severity,
                            alert.timestamp,
                            alert.timestamp,
                        ),
                    )
                    case_id = cur.fetchone()[0]
                    is_new = True

                cur.execute(
                    "UPDATE alerts SET fingerprint = %s, case_id = %s WHERE source_id = %s",
                    (fingerprint, case_id, alert.source_id),
                )
            conn.commit()
            return case_id, is_new
        finally:
            conn.close()

    def list_cases(self) -> list[dict]:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT c.id, c.rule_name, c.severity, c.occurrence_count,
                           c.first_seen, c.last_seen, c.status,
                           v.verdict, v.confidence,
                           v.severity   AS verdict_severity,
                           m.human_verdict, m.validated_at,
                           COALESCE(g.n, 0) AS security_override_count
                    FROM cases c
                    LEFT JOIN LATERAL (
                        SELECT verdict, confidence, severity
                        FROM verdicts
                        WHERE case_id = c.id
                        ORDER BY created_at DESC
                        LIMIT 1
                    ) v ON TRUE
                    LEFT JOIN LATERAL (
                        SELECT human_verdict, validated_at
                        FROM case_memory
                        WHERE case_id = c.id AND validated_by_human = TRUE
                        ORDER BY validated_at DESC NULLS LAST
                        LIMIT 1
                    ) m ON TRUE
                    LEFT JOIN LATERAL (
                        SELECT count(*) AS n
                        FROM audit_log
                        WHERE case_id = c.id AND event_type = 'security_override'
                    ) g ON TRUE
                    ORDER BY c.last_seen DESC
                    """
                )
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            conn.close()

    def claim_case(self, case_id: int) -> dict | None:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, rule_name, severity, occurrence_count,
                           first_seen, last_seen, fingerprint
                    FROM cases
                    WHERE id = %s AND status <> 'analyzing'
                    FOR UPDATE SKIP LOCKED
                    """,
                    (case_id,),
                )
                row = cur.fetchone()
                if row is None:
                    conn.commit()
                    return None
                cols = [d[0] for d in cur.description]
                case = dict(zip(cols, row))
                cur.execute(
                    "UPDATE cases SET status = 'analyzing' WHERE id = %s", (case_id,)
                )
            conn.commit()
            return case
        finally:
            conn.close()

    def claim_next_case(self) -> dict | None:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, rule_name, severity, occurrence_count,
                           first_seen, last_seen, fingerprint
                    FROM cases
                    WHERE status = 'pending'
                    ORDER BY
                        CASE severity
                            WHEN 'critical' THEN 0
                            WHEN 'high'     THEN 1
                            WHEN 'medium'   THEN 2
                            ELSE 3
                        END,
                        first_seen ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                    """
                )
                row = cur.fetchone()
                if row is None:
                    conn.commit()
                    return None
                cols = [d[0] for d in cur.description]
                case = dict(zip(cols, row))
                cur.execute(
                    "UPDATE cases SET status = 'analyzing' WHERE id = %s",
                    (case["id"],),
                )
            conn.commit()
            return case
        finally:
            conn.close()

    def get_case_alerts(self, case_id: int) -> list[dict]:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT source_id, rule_name, severity, alert_timestamp,
                           entities, raw
                    FROM alerts
                    WHERE case_id = %s
                    ORDER BY alert_timestamp ASC
                    """,
                    (case_id,),
                )
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            conn.close()

    def mark_case_done(self, case_id: int) -> None:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE cases SET status = 'done' WHERE id = %s",
                    (case_id,),
                )
            conn.commit()
        finally:
            conn.close()

    def reset_cases_to_pending(self, only_status: str | None = None) -> int:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                if only_status is None:
                    cur.execute("UPDATE cases SET status = 'pending'")
                else:
                    cur.execute(
                        "UPDATE cases SET status = 'pending' WHERE status = %s",
                        (only_status,),
                    )
                n = cur.rowcount
            conn.commit()
            return n
        finally:
            conn.close()

    def save_verdict(self, case_id: int, verdict) -> int:
        import json as _json

        steps_data = [
            {
                "n": s.n,
                "thought": s.thought,
                "action": s.action,
                "tool": s.tool,
                "params": s.params,
                "observation": s.observation,
                "open_questions": s.open_questions,
            }
            for s in verdict.steps
        ]
        model = getattr(verdict, "model", None)

        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO verdicts
                        (case_id, client_id, verdict, confidence, severity,
                         rationale, mitre, recommendations, steps,
                         stopped_reason, total_tokens, model)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        case_id,
                        self._client.client_id,
                        verdict.verdict,
                        verdict.confidence,
                        verdict.severity,
                        verdict.rationale,
                        _json.dumps(verdict.mitre),
                        _json.dumps(verdict.recommendations),
                        _json.dumps(steps_data),
                        verdict.stopped_reason,
                        verdict.total_tokens,
                        model,
                    ),
                )
                verdict_id = cur.fetchone()[0]
            conn.commit()
            return verdict_id
        finally:
            conn.close()

    def append_audit(
        self,
        event_type: str,
        actor: str,
        case_id: int | None = None,
        detail: dict | None = None,
        model: str | None = None,
        prompt_version: str | None = None,
        prompt_hash: str | None = None,
    ) -> int:
        import json as _json

        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_log
                        (client_id, event_type, case_id, actor, model,
                         prompt_version, prompt_hash, detail)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        self._client.client_id,
                        event_type,
                        case_id,
                        actor,
                        model,
                        prompt_version,
                        prompt_hash,
                        _json.dumps(detail or {}),
                    ),
                )
                audit_id = cur.fetchone()[0]
            conn.commit()
            return audit_id
        finally:
            conn.close()

    def list_audit(self, case_id: int | None = None, limit: int = 100) -> list[dict]:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                if case_id is not None:
                    cur.execute(
                        """SELECT id, event_type, case_id, actor, model,
                                  prompt_version, prompt_hash, detail, created_at
                           FROM audit_log WHERE case_id = %s
                           ORDER BY created_at DESC LIMIT %s""",
                        (case_id, limit),
                    )
                else:
                    cur.execute(
                        """SELECT id, event_type, case_id, actor, model,
                                  prompt_version, prompt_hash, detail, created_at
                           FROM audit_log ORDER BY created_at DESC LIMIT %s""",
                        (limit,),
                    )
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            conn.close()

    def get_verdict(self, case_id: int) -> dict | None:
        import json as _json

        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT verdict, confidence, severity, rationale, mitre,
                           recommendations, steps, stopped_reason,
                           total_tokens, model, created_at
                    FROM verdicts
                    WHERE case_id = %s
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (case_id,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                cols = [d[0] for d in cur.description]
                data = dict(zip(cols, row))

            for key, default in (("mitre", []), ("recommendations", []), ("steps", [])):
                v = data.get(key)
                if isinstance(v, str):
                    try:
                        data[key] = _json.loads(v)
                    except (ValueError, TypeError):
                        data[key] = default
                elif v is None:
                    data[key] = default
            return data
        finally:
            conn.close()

    def store_case_memory(
        self,
        summary: str,
        embedding: list[float],
        verdict: str,
        case_id: int | None = None,
        severity: str | None = None,
        mitre: list | None = None,
        rationale: str | None = None,
        validated_by_human: bool = False,
        human_verdict: str | None = None,
    ) -> int:
        import json as _json

        vec_str = "[" + ",".join(str(float(x)) for x in embedding) + "]"

        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO case_memory
                        (client_id, case_id, summary, embedding, verdict,
                         severity, mitre, rationale, validated_by_human, human_verdict)
                    VALUES (%s, %s, %s, %s::vector, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        self._client.client_id,
                        case_id,
                        summary,
                        vec_str,
                        verdict,
                        severity,
                        _json.dumps(mitre or []),
                        rationale,
                        validated_by_human,
                        human_verdict,
                    ),
                )
                mem_id = cur.fetchone()[0]
            conn.commit()
            return mem_id
        finally:
            conn.close()

    def search_similar_cases(
        self,
        embedding: list[float],
        limit: int = 5,
        validated_only: bool = False,
        exclude_case_id: int | None = None,
    ) -> list[dict]:
        vec_str = "[" + ",".join(str(float(x)) for x in embedding) + "]"

        conditions = []
        if validated_only:
            conditions.append("validated_by_human = TRUE")
        if exclude_case_id is not None:
            conditions.append("(case_id IS NULL OR case_id <> %(exclu)s)")
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT id, case_id, summary, verdict, severity, mitre,
                           rationale, validated_by_human, human_verdict,
                           human_comment,
                           1 - (embedding <=> %(vec)s::vector) AS similarity
                    FROM case_memory
                    {where}
                    ORDER BY embedding <=> %(vec)s::vector
                    LIMIT %(limite)s
                    """,
                    {"vec": vec_str, "limite": limit, "exclu": exclude_case_id},
                )
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            conn.close()

    def record_human_feedback(
        self,
        memory_id: int,
        validated: bool,
        human_verdict: str | None = None,
        comment: str | None = None,
        analyst: str | None = None,
    ) -> bool:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE case_memory
                    SET validated_by_human = %s,
                        human_verdict = %s,
                        human_comment = %s,
                        validated_at = now()
                    WHERE id = %s
                    RETURNING case_id
                    """,
                    (validated, human_verdict, comment, memory_id),
                )
                row = cur.fetchone()
            conn.commit()
        finally:
            conn.close()

        if row is None:
            return False

        self.append_audit(
            event_type="human_decision",
            actor="human",
            case_id=row[0],
            detail={
                "memory_id": memory_id,
                "validated": validated,
                "human_verdict": human_verdict,
                "comment": comment,
                "analyst": analyst,
                "analyst_verified": False,
            },
        )
        return True

    def get_case(self, case_id: int) -> dict | None:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, client_id, fingerprint, rule_name, severity,
                              occurrence_count, first_seen, last_seen, status, created_at
                       FROM cases WHERE id = %s""",
                    (case_id,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                cols = [d[0] for d in cur.description]
                return dict(zip(cols, row))
        finally:
            conn.close()

    def last_alert_timestamp(self):
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT max(alert_timestamp) FROM alerts")
                row = cur.fetchone()
                return row[0] if row else None
        finally:
            conn.close()

    def aggregate_stats(self) -> dict:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT severity, status, count(*)
                    FROM cases
                    GROUP BY severity, status
                    """
                )
                par_gravite: dict[str, int] = {}
                par_statut: dict[str, int] = {}
                for severity, status, n in cur.fetchall():
                    par_gravite[severity] = par_gravite.get(severity, 0) + n
                    par_statut[status] = par_statut.get(status, 0) + n

                cur.execute(
                    """
                    SELECT d.verdict, count(*)
                    FROM (
                        SELECT DISTINCT ON (case_id) case_id, verdict
                        FROM verdicts
                        ORDER BY case_id, created_at DESC
                    ) d
                    GROUP BY d.verdict
                    """
                )
                par_verdict = {verdict: n for verdict, n in cur.fetchall()}

                cur.execute(
                    """
                    WITH derniers AS (
                        SELECT DISTINCT ON (case_id) case_id, verdict
                        FROM verdicts
                        ORDER BY case_id, created_at DESC
                    )
                    SELECT
                        count(*) FILTER (WHERE m.human_verdict IS NOT NULL),
                        count(*) FILTER (WHERE m.human_verdict = d.verdict)
                    FROM case_memory m
                    JOIN derniers d ON d.case_id = m.case_id
                    WHERE m.validated_by_human = TRUE
                    """
                )
                revus, accord = cur.fetchone() or (0, 0)

            return {
                "by_severity": par_gravite,
                "by_status": par_statut,
                "by_verdict": par_verdict,
                "human": {
                    "reviewed": int(revus or 0),
                    "agreed": int(accord or 0),
                    "corrected": int((revus or 0) - (accord or 0)),
                },
            }
        finally:
            conn.close()

    def ensure_case_memory(self, case_id: int, embedder) -> int | None:
        existant = self.get_memory_id_for_case(case_id)
        if existant is not None:
            return existant

        case = self.get_case(case_id)
        verdict = self.get_verdict(case_id)
        if case is None or verdict is None or embedder is None:
            return None

        from app.analysis.enrich import build_case_summary

        class _Vue:
            mitre = verdict.get("mitre") or []

        summary = build_case_summary(case, self.get_case_alerts(case_id), _Vue())
        return self.store_case_memory(
            summary=summary,
            embedding=embedder.embed(summary),
            case_id=case_id,
            verdict=verdict.get("verdict", "needs_investigation"),
            severity=verdict.get("severity"),
            mitre=verdict.get("mitre") or [],
            rationale=verdict.get("rationale"),
            validated_by_human=False,
        )

    def get_memory_id_for_case(self, case_id: int) -> int | None:
        conn = self._conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM case_memory WHERE case_id = %s "
                    "ORDER BY created_at DESC LIMIT 1",
                    (case_id,),
                )
                row = cur.fetchone()
                return row[0] if row else None
        finally:
            conn.close()
