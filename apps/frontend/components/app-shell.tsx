"use client";

import {
  AlertTriangle,
  BarChart3,
  BookOpen,
  ClipboardCheck,
  FileText,
  LogOut,
  MonitorCog,
  ShieldCheck,
  Siren,
  Users
} from "lucide-react";
import { logout } from "@/lib/api";

const navigation = [
  { id: "dashboard", label: "Dashboard", icon: BarChart3 },
  { id: "assets", label: "Activos", icon: MonitorCog },
  { id: "risks", label: "Riesgos", icon: AlertTriangle },
  { id: "findings", label: "Hallazgos", icon: ClipboardCheck },
  { id: "incidents", label: "Incidentes", icon: Siren },
  { id: "assessments", label: "Evaluaciones", icon: ShieldCheck },
  { id: "reports", label: "Reportes", icon: FileText },
  { id: "awareness", label: "Concientizacion", icon: BookOpen },
  { id: "users", label: "Usuarios", icon: Users }
];

type Props = {
  active: string;
  onNavigate: (id: string) => void;
  children: React.ReactNode;
};

export function AppShell({ active, onNavigate, children }: Props) {
  return (
    <div className="min-h-screen md:grid md:grid-cols-[260px_1fr]">
      <aside className="border-r border-line bg-white">
        <div className="border-b border-line px-5 py-5">
          <p className="text-sm font-semibold uppercase tracking-wide text-accent">SentinelPyme</p>
          <h1 className="text-xl font-semibold text-ink">Postura de ciberseguridad</h1>
        </div>
        <nav className="grid gap-1 p-3">
          {navigation.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`focus-ring flex items-center gap-3 rounded-md px-3 py-2 text-left text-sm ${
                  active === item.id ? "bg-accent text-white" : "text-ink hover:bg-panel"
                }`}
              >
                <Icon className="h-4 w-4" aria-hidden />
                {item.label}
              </button>
            );
          })}
        </nav>
      </aside>
      <main>
        <header className="flex items-center justify-between border-b border-line bg-white px-5 py-4">
          <div>
            <p className="text-sm text-slate-500">Comercial Andes Digital SpA</p>
            <h2 className="text-lg font-semibold">Centro operativo</h2>
          </div>
          <button
            type="button"
            className="focus-ring inline-flex items-center gap-2 rounded-md border border-line px-3 py-2 text-sm"
            onClick={async () => {
              await logout();
              window.location.reload();
            }}
          >
            <LogOut className="h-4 w-4" aria-hidden />
            Salir
          </button>
        </header>
        <div className="p-4 md:p-6">{children}</div>
      </main>
    </div>
  );
}
