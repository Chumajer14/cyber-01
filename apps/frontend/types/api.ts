export type Dashboard = {
  assets_total: number;
  critical_assets: number;
  open_findings: number;
  critical_findings: number;
  open_incidents: number;
  high_or_critical_risks: number;
  recommendations_pending: number;
};

export type Asset = {
  id: string;
  name: string;
  asset_type: string;
  criticality: string;
  status: string;
  owner: string;
  authorized_for_assessment: boolean;
};

export type Risk = {
  id: string;
  title: string;
  level: string;
  inherent_score: number;
  residual_score: number;
  status: string;
};

export type Finding = {
  id: string;
  title: string;
  severity: string;
  score: number;
  status: string;
  responsible: string;
};

export type Incident = {
  id: string;
  title: string;
  severity: string;
  status: string;
  reported_by: string;
};

