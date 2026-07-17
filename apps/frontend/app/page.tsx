"use client";

import { useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AppShell } from "@/components/app-shell";
import { DashboardView } from "@/components/dashboard-view";
import { DataTable } from "@/components/data-table";
import { LoginForm } from "@/components/login-form";
import { getToken } from "@/lib/api";
import type { Asset, Finding, Incident, Risk } from "@/types/api";

const queryClient = new QueryClient();

export default function Home() {
  const [authenticated, setAuthenticated] = useState(() => Boolean(getToken()));
  const [active, setActive] = useState("dashboard");
  if (!authenticated) {
    return <LoginForm onSuccess={() => setAuthenticated(true)} />;
  }
  return (
    <QueryClientProvider client={queryClient}>
      <AppShell active={active} onNavigate={setActive}>
        {active === "dashboard" ? <DashboardView /> : null}
        {active === "assets" ? (
          <DataTable<Asset>
            title="Inventario de activos"
            path="/assets"
            columns={[
              { key: "name", label: "Nombre" },
              { key: "asset_type", label: "Tipo" },
              { key: "criticality", label: "Criticidad" },
              { key: "status", label: "Estado" },
              { key: "owner", label: "Propietario" }
            ]}
          />
        ) : null}
        {active === "risks" ? (
          <DataTable<Risk>
            title="Matriz de riesgos"
            path="/risks"
            columns={[
              { key: "title", label: "Riesgo" },
              { key: "level", label: "Nivel" },
              { key: "inherent_score", label: "Inherente" },
              { key: "residual_score", label: "Residual" },
              { key: "status", label: "Estado" }
            ]}
          />
        ) : null}
        {active === "findings" ? (
          <DataTable<Finding>
            title="Hallazgos"
            path="/findings"
            columns={[
              { key: "title", label: "Hallazgo" },
              { key: "severity", label: "Severidad" },
              { key: "score", label: "Puntaje" },
              { key: "status", label: "Estado" },
              { key: "responsible", label: "Responsable" }
            ]}
          />
        ) : null}
        {active === "incidents" ? (
          <DataTable<Incident>
            title="Incidentes"
            path="/incidents"
            columns={[
              { key: "title", label: "Incidente" },
              { key: "severity", label: "Severidad" },
              { key: "status", label: "Estado" },
              { key: "reported_by", label: "Reportado por" }
            ]}
          />
        ) : null}
        {["assessments", "reports", "awareness", "users"].includes(active) ? (
          <div className="rounded-md border border-line bg-white p-6">
            <h3 className="font-semibold">Modulo {active}</h3>
            <p className="mt-2 text-sm text-slate-600">Disponible en la API y preparado para ampliar flujos de detalle.</p>
          </div>
        ) : null}
      </AppShell>
    </QueryClientProvider>
  );
}
