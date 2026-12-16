from __future__ import annotations

import re
import time

from groq import Groq

from app.adapters.llm.base import LLMAdapter, LLMResponse

DEFAULT_MODEL = "qwen/qwen3.6-27b"

DEFAULT_FALLBACK_MODEL = "openai/gpt-oss-120b"

_TPD = re.compile(r"tokens?\s+per\s+day|\bTPD\b", re.IGNORECASE)

_TROP_GROS = re.compile(
    r"request\s+too\s+large|request\s+entity\s+too\s+large|\b413\b",
    re.IGNORECASE,
)


def _est_quota_journalier(exc: Exception) -> bool:
    return bool(_TPD.search(str(exc)))


def _est_rate_limit(exc: Exception) -> bool:
    texte = str(exc).lower()
    return "rate_limit" in texte or "429" in texte


def _est_requete_trop_grosse(exc: Exception) -> bool:
    return bool(_TROP_GROS.search(str(exc)))


class RequeteTropGrosse(RuntimeError):
    pass


class GroqLLMAdapter(LLMAdapter):
    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_MODEL,
        fallback_model: str | None = DEFAULT_FALLBACK_MODEL,
    ) -> None:
        self._model = model
        self._fallback_model = fallback_model if fallback_model != model else None
        self._client = Groq(api_key=api_key)

    def _appeler(
        self, modele: str, messages: list[dict], temperature: float, max_tokens: int
    ) -> LLMResponse:
        resp = self._client.chat.completions.create(
            model=modele,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        choice = resp.choices[0]
        usage = resp.usage
        return LLMResponse(
            content=choice.message.content or "",
            model=modele,
            prompt_tokens=usage.prompt_tokens if usage else 0,
            completion_tokens=usage.completion_tokens if usage else 0,
        )

    def complete(
        self,
        messages: list[dict],
        temperature: float = 0.2,
        max_tokens: int = 1024,
    ) -> LLMResponse:
        for attempt in range(4):
            try:
                return self._appeler(self._model, messages, temperature, max_tokens)
            except Exception as exc:
                if _est_requete_trop_grosse(exc):
                    if self._fallback_model is not None:
                        print(
                            f"  [repli] requête trop grosse pour {self._model}, "
                            f"tentative sur {self._fallback_model}"
                        )
                        try:
                            return self._appeler(
                                self._fallback_model, messages, temperature, max_tokens
                            )
                        except Exception as exc_repli:
                            if not _est_requete_trop_grosse(exc_repli):
                                raise
                            exc = exc_repli
                    raise RequeteTropGrosse(
                        "La conversation de l'enquête dépasse ce que ce modèle "
                        "accepte en une requête. Attendre n'y changera rien : "
                        "choisissez un modèle au plafond plus large, ou relancez "
                        "l'enquête. "
                        f"({str(exc)[:200]})"
                    ) from exc

                if not _est_rate_limit(exc):
                    raise

                if _est_quota_journalier(exc):
                    if self._fallback_model is None:
                        raise
                    print(
                        f"  [repli] quota journalier épuisé sur {self._model}, "
                        f"bascule sur {self._fallback_model} pour cet appel"
                    )
                    return self._appeler(
                        self._fallback_model, messages, temperature, max_tokens
                    )

                if attempt < 3:
                    time.sleep(8 * (attempt + 1))
                    continue
                raise

        raise RuntimeError("Échec après retries")

    def health_check(self) -> bool:
        try:
            r = self.complete(
                messages=[{"role": "user", "content": "ping"}],
                max_tokens=5,
            )
            return bool(r.content)
        except Exception:
            return False
