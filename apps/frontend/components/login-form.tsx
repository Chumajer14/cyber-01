"use client";

import { useState } from "react";
import { LockKeyhole, Mail } from "lucide-react";
import { login } from "@/lib/api";

export function LoginForm({ onSuccess }: { onSuccess: () => void }) {
  const [email, setEmail] = useState("admin@sentinelpyme.local");
  const [password, setPassword] = useState("DemoSentinel2026!");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await login(email, password);
      onSuccess();
    } catch {
      setError("No se pudo iniciar sesion con las credenciales indicadas.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="grid min-h-screen place-items-center bg-panel p-4">
      <form onSubmit={onSubmit} className="w-full max-w-sm rounded-lg border border-line bg-white p-6 shadow-sm">
        <p className="text-sm font-semibold uppercase tracking-wide text-accent">SentinelPyme</p>
        <h1 className="mt-1 text-2xl font-semibold">Ingreso seguro</h1>
        <label className="mt-6 block text-sm font-medium" htmlFor="email">
          Correo
        </label>
        <div className="mt-2 flex items-center gap-2 rounded-md border border-line px-3 py-2">
          <Mail className="h-4 w-4 text-slate-500" aria-hidden />
          <input id="email" className="w-full outline-none" value={email} onChange={(event) => setEmail(event.target.value)} />
        </div>
        <label className="mt-4 block text-sm font-medium" htmlFor="password">
          Contrasena
        </label>
        <div className="mt-2 flex items-center gap-2 rounded-md border border-line px-3 py-2">
          <LockKeyhole className="h-4 w-4 text-slate-500" aria-hidden />
          <input id="password" type="password" className="w-full outline-none" value={password} onChange={(event) => setPassword(event.target.value)} />
        </div>
        {error ? <p className="mt-4 rounded-md bg-red-50 p-3 text-sm text-danger">{error}</p> : null}
        <button type="submit" disabled={loading} className="focus-ring mt-6 w-full rounded-md bg-accent px-4 py-2 font-medium text-white disabled:opacity-60">
          {loading ? "Validando..." : "Entrar"}
        </button>
      </form>
    </div>
  );
}

