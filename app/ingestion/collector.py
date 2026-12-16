from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.adapters.siem.base import SIEMAdapter
from app.core.registry import ClientConfig
from app.ingestion.fingerprint import compute_fingerprint
from app.storage.repository import AlertRepository


class Collector:
    def __init__(
        self,
        client: ClientConfig,
        siem: SIEMAdapter,
        repo: AlertRepository | None = None,
        initial_lookback_days: int = 30,
    ) -> None:
        self._client = client
        self._siem = siem
        self._repo = repo or AlertRepository(client)
        self._initial_lookback_days = initial_lookback_days

    def next_window(self) -> tuple[datetime, str]:
        dernier = self._repo.last_alert_timestamp()
        if dernier is not None:
            if dernier.tzinfo is None:
                dernier = dernier.replace(tzinfo=timezone.utc)
            return dernier, "dernière alerte connue"

        depart = datetime.now(timezone.utc) - timedelta(
            days=self._initial_lookback_days
        )
        return (
            depart,
            f"première collecte, rattrapage sur {self._initial_lookback_days} jours",
        )

    def collect_once(self) -> dict:
        depuis, origine = self.next_window()
        resultat = {
            "since": depuis.isoformat(),
            "since_origin": origine,
            "fetched": 0,
            "new_alerts": 0,
            "duplicates": 0,
            "new_cases": 0,
            "attached": 0,
            "case_ids": [],
            "error": None,
        }

        try:
            alertes = self._siem.fetch_alerts(since=depuis)
        except Exception as exc:
            resultat["error"] = f"{type(exc).__name__}: {exc}"
            return resultat

        if not alertes:
            try:
                vivant = self._siem.health_check()
            except Exception:
                vivant = False
            if not vivant:
                resultat["error"] = (
                    "SIEM injoignable (aucune alerte renvoyée et health_check en échec)"
                )
                return resultat

        resultat["fetched"] = len(alertes)
        touches: set[int] = set()

        for alerte in alertes:
            try:
                nouvelle = self._repo.save_alert(alerte)
                if not nouvelle:
                    resultat["duplicates"] += 1
                    continue

                resultat["new_alerts"] += 1
                case_id, est_nouveau = self._repo.upsert_case(
                    alerte, compute_fingerprint(alerte)
                )
                touches.add(case_id)
                if est_nouveau:
                    resultat["new_cases"] += 1
                else:
                    resultat["attached"] += 1
            except Exception as exc:
                print(f"  [warn] alerte ignorée à la collecte : {exc}")

        resultat["case_ids"] = sorted(touches)
        return resultat
