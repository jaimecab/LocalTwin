import type { DataRow, DetectedType, ForeignKey, Relationship, SchemaInfo, SynthStrategy, TableSchema, TablesMap } from './types';

const EMAIL_RE = /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IBAN_RE = /^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/;
const CREDIT_CARD_RE = /^(?:\d[ \-]?){13,19}$/;
const SSN_DNI_RE = /^(?:\d{3}-\d{2}-\d{4}|\d{8}[A-Z]|[XYZ]\d{7}[A-Z])$/i;
const PHONE_RE = /^\+?\d[\d\s\-()]{6,18}\d$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?)?/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const PII_TYPES = new Set<DetectedType>([
  'email', 'phone', 'iban', 'credit_card', 'ssn_dni', 'ipv4', 'full_name', 'address',
]);

const NAME_HINTS = ['full_name', 'fullname', 'first_name', 'last_name', 'patient_name', 'employee_name', 'customer_name', 'name'];
const ADDRESS_HINTS = ['address', 'street', 'postal', 'zip_code', 'home_addr'];
const SSN_HINTS = ['ssn', 'dni', 'nie', 'nif', 'national_id', 'tax_id', 'passport'];
const PHONE_HINTS = ['phone', 'mobile', 'tel', 'cell'];
const EMAIL_HINTS = ['email', 'e_mail', 'mail'];
const IBAN_HINTS = ['iban', 'bank_account', 'routing'];
const CC_HINTS = ['card_number', 'credit_card', 'cc_num', 'pan'];
const BOOL_TOKENS = new Set(['true', 'false', 'yes', 'no', '1', '0']);

function matchRatio(vals: string[], re: RegExp): number {
  if (!vals.length) return 0;
  let hits = 0;
  for (const v of vals) {
    if (re.test(v.trim())) hits++;
  }
  return hits / vals.length;
}

function isNumericStr(s: string): boolean {
  if (s === '') return false;
  const n = Number(s);
  return Number.isFinite(n);
}

export function classifyColumn(name: string, rawValues: Array<string | number | boolean | null>) {
  const nonNull = rawValues
    .filter((v) => v !== null && v !== undefined && String(v).trim() !== '')
    .map((v) => String(v).trim());
  const total = Math.max(rawValues.length, 1);
  const nullRate = 1 - nonNull.length / total;
  const sample = nonNull.slice(0, 200);
  const lowName = name.toLowerCase();
  const distinctSet = new Set(nonNull);
  const distinctRatio = distinctSet.size / Math.max(nonNull.length, 1);
  const isUnique = nonNull.length > 0 && distinctSet.size === nonNull.length;

  let detectedType: DetectedType = 'categorical';
  let confidence = 0.75;
  let strategy: SynthStrategy = 'empirical_category';
  let isInt = false;

  if (!sample.length) {
    return {
      name,
      detected_type: detectedType,
      is_pii: false,
      confidence: 0.5,
      null_rate: 1,
      distinct_count: 0,
      is_unique: false,
      is_int: false,
      strategy,
    };
  }

  const emailR = matchRatio(sample, EMAIL_RE);
  if (emailR >= 0.7 || (EMAIL_HINTS.some((h) => lowName.includes(h)) && emailR >= 0.5)) {
    detectedType = 'email'; confidence = Math.max(0.95, emailR); strategy = 'synthetic_pii';
  } else if (matchRatio(sample, IPV4_RE) >= 0.7) {
    detectedType = 'ipv4'; confidence = matchRatio(sample, IPV4_RE); strategy = 'synthetic_pii';
  } else if (
    matchRatio(sample.map((s) => s.replace(/\s+/g, '')), IBAN_RE) >= 0.7 ||
    (IBAN_HINTS.some((h) => lowName.includes(h)) && matchRatio(sample.map((s) => s.replace(/\s+/g, '')), IBAN_RE) >= 0.5)
  ) {
    detectedType = 'iban'; confidence = 0.96; strategy = 'synthetic_pii';
  } else if (matchRatio(sample, CREDIT_CARD_RE) >= 0.7 && CC_HINTS.some((h) => lowName.includes(h))) {
    detectedType = 'credit_card'; confidence = 0.95; strategy = 'synthetic_pii';
  } else if (
    matchRatio(sample, SSN_DNI_RE) >= 0.65 ||
    (SSN_HINTS.some((h) => lowName.includes(h)) && matchRatio(sample, SSN_DNI_RE) >= 0.5)
  ) {
    detectedType = 'ssn_dni'; confidence = 0.95; strategy = 'synthetic_pii';
  } else if (matchRatio(sample, UUID_RE) >= 0.8) {
    detectedType = 'uuid_id'; confidence = 0.99; strategy = 'synthetic_id';
  } else if (matchRatio(sample, ISO_DATE_RE) >= 0.75) {
    detectedType = 'date'; confidence = matchRatio(sample, ISO_DATE_RE); strategy = 'empirical_date';
  } else if (
    matchRatio(sample, PHONE_RE) >= 0.7 &&
    !lowName.includes('date') && !lowName.includes('dob') &&
    (PHONE_HINTS.some((h) => lowName.includes(h)) || sample.slice(0, 10).some((s) => s.includes('+') || (s.match(/-/g) ?? []).length >= 2))
  ) {
    detectedType = 'phone'; confidence = matchRatio(sample, PHONE_RE); strategy = 'synthetic_pii';
  } else if (
    NAME_HINTS.includes(lowName) ||
    ((lowName.endsWith('_name') || lowName.endsWith('fullname')) &&
      !lowName.includes('company') && !lowName.includes('clinic') && !lowName.includes('product') &&
      distinctRatio > 0.4)
  ) {
    detectedType = 'full_name'; confidence = 0.89; strategy = 'synthetic_pii';
  } else if (ADDRESS_HINTS.some((h) => lowName.includes(h))) {
    detectedType = 'address'; confidence = 0.86; strategy = 'synthetic_pii';
  }

  if (detectedType === 'categorical') {
    const allBool = sample.every((s) => BOOL_TOKENS.has(s.toLowerCase()));
    const hasWordBool = sample.some((s) => ['true', 'false', 'yes', 'no'].includes(s.toLowerCase()));
    if (allBool && hasWordBool) {
      detectedType = 'boolean'; confidence = 0.98; strategy = 'empirical_category';
    }
  }

  if (detectedType === 'categorical' && !lowName.endsWith('_id') && lowName !== 'id') {
    const numHits = sample.filter(isNumericStr).length;
    if (numHits / sample.length >= 0.9) {
      detectedType = 'numeric';
      confidence = numHits / sample.length;
      strategy = 'gaussian_copula';
      isInt = sample.every((s) => !s.includes('.') && Number.isInteger(Number(s)));
    }
  }

  if (detectedType === 'categorical' && (lowName.endsWith('_id') || lowName === 'id') && distinctRatio >= 0.3) {
    detectedType = 'uuid_id';
    confidence = 0.95;
    strategy = 'synthetic_id';
  }

  return {
    name,
    detected_type: detectedType,
    is_pii: PII_TYPES.has(detectedType),
    confidence: Math.round(confidence * 1000) / 1000,
    null_rate: Math.round(nullRate * 10000) / 10000,
    distinct_count: distinctSet.size,
    is_unique: isUnique,
    is_int: isInt,
    strategy,
  };
}

export function detectSchemaAndRelationships(tables: TablesMap): SchemaInfo {
  const schemas: Record<string, TableSchema> = {};
  const pkCandidates: Record<string, { table: string; vals: Set<string> }> = {};

  for (const [tname, rows] of Object.entries(tables)) {
    const cols = rows.length ? Object.keys(rows[0]) : [];
    const colProfiles = cols.map((c) => classifyColumn(c, rows.map((r) => r[c] ?? null)));
    let pkCol: string | null = null;
    for (const cp of colProfiles) {
      if (cp.is_unique && (cp.name.toLowerCase().endsWith('_id') || cp.name.toLowerCase() === 'id')) {
        pkCol = cp.name;
        pkCandidates[cp.name] = {
          table: tname,
          vals: new Set(rows.map((r) => String(r[cp.name] ?? '')).filter(Boolean)),
        };
        break;
      }
    }
    schemas[tname] = {
      row_count: rows.length,
      primary_key: pkCol,
      columns: colProfiles,
      foreign_keys: [],
    };
  }

  const relationships: Relationship[] = [];
  for (const [tname, rows] of Object.entries(tables)) {
    if (!rows.length) continue;
    for (const cp of schemas[tname].columns) {
      if (cp.name === schemas[tname].primary_key) continue;
      const pkInfo = pkCandidates[cp.name];
      if (!pkInfo || pkInfo.table === tname || !pkInfo.vals.size) continue;
      const childVals = rows.map((r) => String(r[cp.name] ?? '').trim()).filter(Boolean);
      if (!childVals.length) continue;
      const overlap = childVals.filter((v) => pkInfo.vals.has(v)).length / childVals.length;
      if (overlap >= 0.8) {
        cp.strategy = 'keep_fk';
        cp.fk_target = `${pkInfo.table}.${cp.name}`;
        const fk: ForeignKey = { column: cp.name, parent_table: pkInfo.table, parent_column: cp.name };
        schemas[tname].foreign_keys.push(fk);
        relationships.push({
          child_table: tname,
          child_column: cp.name,
          parent_table: pkInfo.table,
          parent_column: cp.name,
        });
      }
    }
  }

  return { tables: schemas, relationships };
}
