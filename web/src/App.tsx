import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Layout } from "./components/Layout";
import { PageLoader } from "./components/ui";
import { get } from "./lib/api";
import { events } from "./lib/events";
import { Dashboard } from "./pages/Dashboard";
import { LoginPage } from "./pages/Login";
import { CapturesPage, ComparePage, DoctorPage, LogsPage } from "./pages/Misc";
import { IntegrationsPage, LibraryPage, SchedulesPage, SettingsPage } from "./pages/Config";
import { NetworksPage } from "./pages/Networks";
import { TopologyPage } from "./pages/Topology";
import { NodeDetailPage } from "./pages/NodeDetail";
import { NodesPage } from "./pages/Nodes";
import { PolicyPage } from "./pages/Policy";
import { RunDetailPage } from "./pages/RunDetail";
import { RunsPage } from "./pages/Runs";
import { ScenarioEditorPage } from "./pages/ScenarioEditor";
import { ScenariosPage } from "./pages/Scenarios";
import { SetupPage } from "./pages/Setup";

function Protected() {
  const location = useLocation();
  const { data: setup, isLoading: setupLoading } = useQuery({
    queryKey: ["setup"], queryFn: () => get<{ setup_complete: boolean }>("/setup/status"), staleTime: 60_000,
  });
  const me = useQuery({ queryKey: ["me"], queryFn: () => get("/auth/me"), retry: false, enabled: !!setup?.setup_complete });
  useEffect(() => {
    if (me.data) events.start();
  }, [me.data]);
  if (setupLoading) return <PageLoader />;
  if (setup && !setup.setup_complete) return <Navigate to="/setup" replace />;
  if (me.isLoading) return <PageLoader />;
  if (me.isError) return <Navigate to={`/login?next=${encodeURIComponent(location.pathname)}`} replace />;
  return <Layout />;
}

export function App() {
  return (
    <Routes>
      <Route path="/setup" element={<SetupPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route element={<Protected />}>
        <Route index element={<Dashboard />} />
        <Route path="nodes" element={<NodesPage />} />
        <Route path="nodes/:id" element={<NodeDetailPage />} />
        <Route path="networks" element={<NetworksPage />} />
        <Route path="topology" element={<TopologyPage />} />
        <Route path="scenarios" element={<ScenariosPage />} />
        <Route path="scenarios/:id" element={<ScenarioEditorPage />} />
        <Route path="runs" element={<RunsPage />} />
        <Route path="runs/:id" element={<RunDetailPage />} />
        <Route path="compare" element={<ComparePage />} />
        <Route path="policy" element={<PolicyPage />} />
        <Route path="captures" element={<CapturesPage />} />
        <Route path="logs" element={<LogsPage />} />
        <Route path="library" element={<LibraryPage />} />
        <Route path="schedules" element={<SchedulesPage />} />
        <Route path="integrations" element={<IntegrationsPage />} />
        <Route path="doctor" element={<DoctorPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
