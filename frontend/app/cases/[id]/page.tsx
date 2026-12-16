import type { Metadata } from "next";

import { CaseDetail } from "@/components/case-detail";

type PageProps = { params: Promise<{ id: string }> };

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { id } = await params;
  return { title: `Cas #${id}` };
}

export default async function CasePage({ params }: PageProps) {
  const { id } = await params;
  return <CaseDetail id={id} />;
}
