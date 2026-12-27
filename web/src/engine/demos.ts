import type { DataRow, TablesMap } from './types';

function seeded(seed: number) {
  let a = seed >>> 0;
  const r = () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const choice = <T,>(xs: T[]): T => xs[Math.floor(r() * xs.length)];
  const gauss = () => {
    let u = 0, v = 0;
    while (!u) u = r();
    while (!v) v = r();
    return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
  };
  return { r, choice, gauss };
}

export interface DemoPack {
  id: 'saas' | 'healthcare' | 'hr';
  label: string;
  tag: string;
  description: string;
  tables: TablesMap;
}

const REAL_FIRST = ['Elena', 'Marcus', 'Priya', 'Javier', 'Chloe', 'Henrik', 'Amina', 'Lucas', 'Satoshi', 'Rachel', 'Omar', 'Giulia'];
const REAL_LAST = ['Vargas', 'Hoffmann', 'Nair', 'Bennett', 'Lindholm', 'Khoury', 'Conti', 'Szymanski', 'Cho', 'Morales', 'Petrov', 'Gomez'];
const COUNTRIES = ['ES', 'DE', 'GB', 'FR', 'US', 'NL'];

function makeSaasDemo(): TablesMap {
  const rng = seeded(20261);
  const customers: DataRow[] = [];
  for (let i = 1; i <= 120; i++) {
    const spend = Math.round(Math.max(800, 12000 + rng.gauss() * 5500));
    const churn = Math.round(Math.max(0.03, Math.min(0.95, 0.86 - spend / 26000 + rng.gauss() * 0.08)) * 1000) / 1000;
    const seats = Math.max(2, Math.round(spend / 480 + rng.gauss() * 4));
    const fn = REAL_FIRST[i % REAL_FIRST.length];
    const ln = REAL_LAST[(i * 3) % REAL_LAST.length];
    const cc = COUNTRIES[i % COUNTRIES.length];
    customers.push({
      customer_id: `CUST-${String(i).padStart(4, '0')}`,
      full_name: `${fn} ${ln}`,
      email: `${fn.toLowerCase()}.${ln.toLowerCase()}${i}@acme-client.com`,
      phone: `+34-612-${String(100 + (i * 7) % 899)}-${String(1000 + (i * 13) % 8999)}`,
      iban: `${cc}8937040044053201${String(1000 + i)}`,
      plan: spend > 16000 ? 'Enterprise' : spend > 9000 ? 'Growth' : 'Starter',
      country: cc,
      seats,
      annual_spend_eur: spend,
      churn_risk_score: churn,
      signup_date: `2025-${String((i % 12) + 1).padStart(2, '0')}-${String((i % 27) + 1).padStart(2, '0')}`,
    });
  }
  const invoices: DataRow[] = [];
  for (let j = 1; j <= 360; j++) {
    const cid = `CUST-${String(1 + Math.floor(rng.r() * 120)).padStart(4, '0')}`;
    const amt = Math.round((150 + rng.r() * 3800) * 100) / 100;
    const tax = Math.round(amt * 0.21 * 100) / 100;
    invoices.push({
      invoice_id: `INV-${String(j).padStart(5, '0')}`,
      customer_id: cid,
      amount_eur: amt,
      tax_eur: tax,
      paid: rng.r() > 0.12 ? 'true' : 'false',
      issued_date: `2026-${String((j % 12) + 1).padStart(2, '0')}-${String((j % 27) + 1).padStart(2, '0')}`,
    });
  }
  return { customers, invoices };
}

function makeHealthcareDemo(): TablesMap {
  const rng = seeded(20262);
  const patients: DataRow[] = [];
  const bloods = ['O+', 'A+', 'B+', 'AB+', 'O-', 'A-'];
  const diags = ['Healthy', 'Hypertension', 'Pre-Diabetic', 'Metabolic'];
  for (let i = 1; i <= 100; i++) {
    const bmi = Math.round(Math.max(17, Math.min(42, 26.2 + rng.gauss() * 4.6)) * 10) / 10;
    const bp = Math.round((90 + bmi * 1.48 + rng.gauss() * 7) * 10) / 10;
    const glucose = Math.round((62 + bmi * 1.85 + rng.gauss() * 11) * 10) / 10;
    const fn = REAL_FIRST[(i * 2) % REAL_FIRST.length];
    const ln = REAL_LAST[(i * 5) % REAL_LAST.length];
    patients.push({
      patient_id: `PT-${String(i).padStart(4, '0')}`,
      full_name: `${fn} ${ln}`,
      ssn: `${String(100 + (i * 5) % 799)}-${String(10 + (i * 3) % 89)}-${String(1000 + (i * 19) % 8999)}`,
      email: `patient.${i}@clinic-real.org`,
      dob: `${1955 + (i % 48)}-${String((i % 12) + 1).padStart(2, '0')}-${String((i % 27) + 1).padStart(2, '0')}`,
      blood_type: rng.choice(bloods),
      bmi,
      systolic_bp: bp,
      glucose_mg_dl: glucose,
      diagnosis: bmi > 31 ? 'Metabolic' : bmi > 27 ? 'Hypertension' : rng.choice(diags),
    });
  }
  const lab_visits: DataRow[] = [];
  for (let j = 1; j <= 280; j++) {
    const pid = `PT-${String(1 + Math.floor(rng.r() * 100)).padStart(4, '0')}`;
    lab_visits.push({
      visit_id: `VIS-${String(j).padStart(5, '0')}`,
      patient_id: pid,
      visit_date: `2026-${String((j % 12) + 1).padStart(2, '0')}-${String((j % 27) + 1).padStart(2, '0')}`,
      bill_usd: Math.round(Math.max(55, 310 + rng.gauss() * 115) * 100) / 100,
      insured: rng.r() > 0.18 ? 'true' : 'false',
    });
  }
  return { patients, lab_visits };
}

function makeHrDemo(): TablesMap {
  const rng = seeded(20263);
  const employees: DataRow[] = [];
  const depts = ['Engineering', 'Sales', 'Product', 'Finance', 'Operations'];
  const levels = ['L3', 'L4', 'L5', 'L6', 'L7'];
  for (let i = 1; i <= 150; i++) {
    const yrs = Math.max(1, Math.round(1 + rng.r() * 18));
    const salary = Math.round(Math.max(32000, 38000 + yrs * 5800 + rng.gauss() * 8500));
    const bonus = Math.round(Math.max(0, salary * (0.08 + rng.r() * 0.14)));
    const fn = REAL_FIRST[(i * 3) % REAL_FIRST.length];
    const ln = REAL_LAST[(i * 7) % REAL_LAST.length];
    employees.push({
      emp_id: `EMP-${String(i).padStart(4, '0')}`,
      full_name: `${fn} ${ln}`,
      work_email: `${fn.toLowerCase()}.${ln.toLowerCase()}${i}@corp-internal.io`,
      national_id: `${String(10000000 + i * 7919)}K`,
      ip_address: `10.24.${i % 12}.${10 + (i % 200)}`,
      department: rng.choice(depts),
      level: levels[Math.min(4, Math.floor(yrs / 4))],
      years_exp: yrs,
      salary_eur: salary,
      bonus_eur: bonus,
    });
  }
  return { employees };
}

export const DEMO_PACKS: DemoPack[] = [
  {
    id: 'saas',
    label: 'SaaS Billing & CRM',
    tag: '2 Tables · FK',
    description: '120 customers + 360 invoices with IBAN/email PII & spend↔churn correlation.',
    tables: makeSaasDemo(),
  },
  {
    id: 'healthcare',
    label: 'Healthcare HIPAA',
    tag: '2 Tables · FK',
    description: '100 patients + 280 lab visits with SSN/DOB PII & BMI↔BP↔glucose correlations.',
    tables: makeHealthcareDemo(),
  },
  {
    id: 'hr',
    label: 'HR Payroll',
    tag: '1 Table',
    description: '150 employees with DNI/IP/email PII & experience↔salary↔bonus correlations.',
    tables: makeHrDemo(),
  },
];
