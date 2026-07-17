"use client";

import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "@/lib/api";
import type { Dashboard } from "@/types/api";

export function DashboardView() {
  const { data, isLoading, error } = useQuery({ queryKey: ["dashboard"], queryFn: () => apiFetch<Dashboard>("/dashboard") });
  if (isLoading) return <div className="rounded-md bg-white p-6">Cargando indicadores...</div>;
  if (error || !data) return <div className="rounded-md bg-red-50 p-6 text-danger">No se pudo cargar el dashboard.</div>;
  const cards = [
    ["Activos", data.assets_total],
    ["Activos criticos", data.critical_assets],
    ["Hallazgos abiertos", data.open_findings],
    ["Incidentes abiertos", data.open_incidents],
    ["Riesgos altos", data.high_or_critical_risks],
    ["Recomendaciones", data.recommendations_pending]
  ];
  const chartData = cards.map(([name, value]) => ({ name, value }));
  return (
    <section className="grid gap-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {cards.map(([label, value]) => (
          <article key={label} className="rounded-md border border-line bg-white p-4">
            <p className="text-sm text-slate-500">{label}</p>
            <p className="mt-2 text-3xl font-semibold">{value}</p>
          </article>
        ))}
      </div>
      <div className="h-80 rounded-md border border-line bg-white p-4">
        <h3 className="mb-4 font-semibold">Resumen operativo</h3>
        <ResponsiveContainer width="100%" height="85%">
          <BarChart data={chartData}>
            <CartesianGrid strokeDasharray="3 3" />
            <XAxis dataKey="name" />
            <YAxis allowDecimals={false} />
            <Tooltip />
            <Bar dataKey="value" fill="#0f766e" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

