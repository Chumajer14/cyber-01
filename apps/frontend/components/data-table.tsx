"use client";

import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "@/lib/api";

type Column<T> = {
  key: keyof T;
  label: string;
};

type Props<T> = {
  title: string;
  path: string;
  columns: Column<T>[];
};

export function DataTable<T extends { id: string }>({ title, path, columns }: Props<T>) {
  const { data, isLoading, error } = useQuery({ queryKey: [path], queryFn: () => apiFetch<T[]>(path) });
  if (isLoading) return <div className="rounded-md bg-white p-6">Cargando {title.toLowerCase()}...</div>;
  if (error || !data) return <div className="rounded-md bg-red-50 p-6 text-danger">No se pudo cargar {title.toLowerCase()}.</div>;
  return (
    <section className="rounded-md border border-line bg-white">
      <div className="border-b border-line p-4">
        <h3 className="font-semibold">{title}</h3>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-left text-sm">
          <thead className="bg-panel text-slate-600">
            <tr>
              {columns.map((column) => (
                <th key={String(column.key)} className="px-4 py-3 font-medium">
                  {column.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.map((row) => (
              <tr key={row.id} className="border-t border-line">
                {columns.map((column) => (
                  <td key={String(column.key)} className="px-4 py-3">
                    {String(row[column.key] ?? "")}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

