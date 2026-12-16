import type { Metadata } from "next";

import { TriageQueue } from "@/components/triage-queue";

export const metadata: Metadata = { title: "File de triage" };

export default function FilePage() {
  return <TriageQueue />;
}
