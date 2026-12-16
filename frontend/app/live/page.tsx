import type { Metadata } from "next";

import { LiveAgent } from "@/components/live-agent";

export const metadata: Metadata = { title: "Activité de l'agent" };

export default function LivePage() {
  return <LiveAgent />;
}
