"use client";

import { Button } from "@/components/primitives";
import { IconRefresh, IconWarning } from "@/components/icons";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div role="alert" className="mx-auto max-w-xl px-4 py-20 text-center">
      <span className="inline-flex text-critical">
        <IconWarning size={28} />
      </span>
      <h1 className="mt-3 text-lg font-semibold text-ink">L&apos;écran n&apos;a pas pu s&apos;afficher</h1>
      <p className="mt-1.5 text-muted">
        Une erreur interne à l&apos;interface a interrompu le rendu. Les données côté API ne sont pas
        en cause et n&apos;ont pas été modifiées.
      </p>
      {error.message ? (
        <p className="mono mt-4 break-words rounded-md border border-line bg-surface px-3 py-2 text-left text-sm text-muted">
          {error.message}
          {error.digest ? <span className="block text-faint">digest {error.digest}</span> : null}
        </p>
      ) : null}
      <div className="mt-5 flex justify-center">
        <Button onClick={reset} icon={<IconRefresh size={15} />}>
          Réessayer
        </Button>
      </div>
    </div>
  );
}
