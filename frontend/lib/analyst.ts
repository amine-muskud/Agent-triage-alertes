import * as React from "react";

const CLE = "soc.analyste";

export function lireAnalyste(): string {
  if (typeof window === "undefined") return "";
  try {
    return window.localStorage.getItem(CLE) ?? "";
  } catch {
    return "";
  }
}

export function ecrireAnalyste(nom: string): void {
  if (typeof window === "undefined") return;
  try {
    const borne = nom.slice(0, 120);
    if (borne === "") window.localStorage.removeItem(CLE);
    else window.localStorage.setItem(CLE, borne);
  } catch {
  }
  for (const rappel of abonnes) rappel();
}


const abonnes = new Set<() => void>();

function souscrire(rappel: () => void): () => void {
  abonnes.add(rappel);
  const depuisAutreOnglet = (e: StorageEvent) => {
    if (e.key === CLE) rappel();
  };
  window.addEventListener("storage", depuisAutreOnglet);
  return () => {
    abonnes.delete(rappel);
    window.removeEventListener("storage", depuisAutreOnglet);
  };
}

export function useAnalyste(): [string, (nom: string) => void] {
  const nom = React.useSyncExternalStore(souscrire, lireAnalyste, () => "");
  return [nom, ecrireAnalyste];
}
