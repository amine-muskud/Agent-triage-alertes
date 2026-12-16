import type { Metadata } from "next";

import { CaseReport } from "@/components/case-report";

type PageProps = { params: Promise<{ id: string }> };

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { id } = await params;
  return { title: `Rapport d'enquête — cas #${id}` };
}

export default async function RapportPage({ params }: PageProps) {
  const { id } = await params;
  return <CaseReport id={id} />;
}
