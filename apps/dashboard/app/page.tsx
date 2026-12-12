import DashboardClient from "@/components/DashboardClient";
import { loadDashboardData } from "@/lib/data";

export const dynamic = "force-dynamic";

type PageProps = {
  searchParams?: Promise<{
    run_id?: string;
    resource_id?: string;
  }>;
};

const SAFE_QUERY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export default async function Page({ searchParams }: PageProps) {
  const params = (await searchParams) ?? {};
  const safeRunId =
    params.run_id && SAFE_QUERY_ID_RE.test(params.run_id.trim())
      ? params.run_id.trim()
      : undefined;
  const safeResourceId =
    params.resource_id && SAFE_QUERY_ID_RE.test(params.resource_id.trim())
      ? params.resource_id.trim()
      : undefined;
  const initialData = await loadDashboardData(safeRunId, safeResourceId, {
    preferLiveEmpty: Boolean(safeRunId),
  });

  return <DashboardClient initialData={initialData} />;
}