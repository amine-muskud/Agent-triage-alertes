import Link from "next/link";

export default function NotFound() {
  return (
    <div className="mx-auto max-w-xl px-4 py-20 text-center">
      <h1 className="text-lg font-semibold text-ink">Cette page n&apos;existe pas</h1>
      <p className="mt-1.5 text-muted">
        La console ne comporte que trois écrans : la file de triage, le détail d&apos;un cas et les
        métriques.
      </p>
      <p className="mt-5">
        <Link href="/" className="text-accent">
          Retour à la file de triage
        </Link>
      </p>
    </div>
  );
}
