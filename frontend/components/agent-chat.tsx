"use client";

import * as React from "react";

import { ApiError, askAgent } from "@/lib/api";

import { IconChevronDown, IconChevronRight, IconSearch, IconWarning } from "./icons";
import { Button, Callout } from "./primitives";

type Message = { role: "user" | "assistant"; content: string; flags?: string[] };

export function AgentChat({ caseId, hasVerdict }: { caseId: number; hasVerdict: boolean }) {
  const [ouvert, setOuvert] = React.useState(false);
  const [messages, setMessages] = React.useState<Message[]>([]);
  const [question, setQuestion] = React.useState("");
  const [enCours, setEnCours] = React.useState(false);
  const [erreur, setErreur] = React.useState<string | null>(null);
  const finRef = React.useRef<HTMLDivElement>(null);
  const champRef = React.useRef<HTMLTextAreaElement>(null);

  React.useEffect(() => {
    if (messages.length > 0) finRef.current?.scrollIntoView({ block: "nearest" });
  }, [messages]);

  async function envoyer(texte: string) {
    const propre = texte.trim();
    if (!propre || enCours) return;

    const historique = messages.map(({ role, content }) => ({ role, content }));
    setMessages((m) => [...m, { role: "user", content: propre }]);
    setQuestion("");
    setEnCours(true);
    setErreur(null);

    try {
      const reponse = await askAgent(caseId, propre, historique);
      setMessages((m) => [
        ...m,
        { role: "assistant", content: reponse.answer, flags: reponse.flags },
      ]);
    } catch (cause) {
      const message =
        cause instanceof ApiError
          ? cause.status === 503
            ? "Le modèle n'a pas répondu. Il est peut-être saturé — réessayez dans un instant."
            : cause.message
          : String(cause);
      setErreur(message);
      setMessages((m) => m.slice(0, -1));
      setQuestion(propre);
    } finally {
      setEnCours(false);
    }
  }

  if (!ouvert) {
    return (
      <button
        type="button"
        onClick={() => {
          setOuvert(true);
          window.setTimeout(() => champRef.current?.focus(), 0);
        }}
        className="flex w-full items-center gap-2.5 rounded-md border border-line bg-surface px-4 py-3 text-left transition-colors duration-[var(--dur-fast)] hover:border-line-strong hover:bg-raised"
      >
        <span className="text-muted">
          <IconSearch size={16} />
        </span>
        <span className="flex-1 text-ink">Interroger l&apos;agent sur cette enquête</span>
        <span className="text-faint">
          <IconChevronRight size={16} />
        </span>
      </button>
    );
  }

  return (
    <section
      aria-label="Dialogue avec l'agent"
      className="rounded-md border border-line bg-surface animate-fade"
    >
      <div className="flex items-center gap-2.5 border-b border-line px-4 py-2.5">
        <span className="text-muted">
          <IconSearch size={16} />
        </span>
        <h3 className="flex-1 font-semibold text-ink">Dialogue avec l&apos;agent</h3>
        <Button size="sm" variant="quiet" onClick={() => setOuvert(false)} aria-expanded>
          <span className="inline-flex items-center gap-1">
            Replier
            <IconChevronDown size={14} />
          </span>
        </Button>
      </div>

      <div className="max-h-[26rem] overflow-y-auto px-4 py-3">
        {messages.length === 0 ? (
          <div>
            <p className="measure text-sm text-muted">
              L&apos;agent explique l&apos;enquête qu&apos;il a menée : son raisonnement, ce que ses
              outils ont renvoyé, pourquoi il a écarté une piste. Il n&apos;a pas accès au SIEM
              pendant cette conversation et ne peut pas changer son verdict — corriger reste votre
              décision, en bas de l&apos;écran.
            </p>

            {hasVerdict ? (
              <ul className="mt-3 flex flex-wrap gap-2">
                {SUGGESTIONS.map((s) => (
                  <li key={s}>
                    <button
                      type="button"
                      onClick={() => envoyer(s)}
                      className="rounded-sm border border-line bg-raised px-2.5 py-1 text-sm text-muted transition-colors duration-[var(--dur-fast)] hover:border-line-strong hover:text-ink"
                    >
                      {s}
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-3 text-sm text-high">
                Ce cas n&apos;a pas encore été analysé : il n&apos;y a pas d&apos;enquête à commenter.
              </p>
            )}
          </div>
        ) : (
          <ol className="space-y-3.5">
            {messages.map((m, i) => (
              <li key={i}>
                <p className="text-xs text-muted">
                  {m.role === "user" ? "Vous" : "L'agent"}
                </p>
                <div
                  className={[
                    "prose mt-1 rounded-md px-3 py-2 whitespace-pre-wrap",
                    m.role === "user"
                      ? "bg-raised text-ink"
                      : "border border-line bg-canvas text-ink",
                  ].join(" ")}
                >
                  {m.content}
                </div>
                {m.flags?.length ? (
                  <p className="mt-1 text-xs text-high">
                    Signalé par les garde-fous : {m.flags.join(", ")}.
                  </p>
                ) : null}
              </li>
            ))}
            {enCours ? (
              <li>
                <p className="text-xs text-muted">L&apos;agent</p>
                <p className="prose mt-1 animate-breathe text-faint">
                  Relecture du dossier…
                </p>
              </li>
            ) : null}
          </ol>
        )}
        <div ref={finRef} />
      </div>

      {erreur ? (
        <div className="px-4 pb-3">
          <Callout tone="high" icon={<IconWarning size={16} />} title="Question non transmise" role="alert">
            <p className="measure text-sm">{erreur}</p>
          </Callout>
        </div>
      ) : null}

      <form
        className="flex items-end gap-2 border-t border-line px-4 py-3"
        onSubmit={(e) => {
          e.preventDefault();
          envoyer(question);
        }}
      >
        <label htmlFor="question-agent" className="sr-only">
          Votre question sur cette enquête
        </label>
        <textarea
          id="question-agent"
          ref={champRef}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              envoyer(question);
            }
          }}
          rows={2}
          disabled={!hasVerdict}
          placeholder={
            hasVerdict
              ? "Pourquoi as-tu écarté l'hypothèse d'une maintenance légitime ?"
              : "Aucune enquête à commenter sur ce cas."
          }
          className="min-h-[2.5rem] flex-1 resize-y rounded-md border border-line-strong bg-raised px-2.5 py-2 text-base text-ink placeholder:text-faint disabled:opacity-45"
        />
        <Button
          type="submit"
          size="md"
          variant="solid"
          loading={enCours}
          disabled={!hasVerdict || question.trim() === ""}
        >
          Demander
        </Button>
      </form>
    </section>
  );
}

const SUGGESTIONS = [
  "Sur quelle preuve exactement repose ce verdict ?",
  "Qu'est-ce qui reste incertain ?",
  "Pourquoi t'être arrêté là ?",
];
