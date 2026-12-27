import type {
  ColumnProfile,
  DetectedType,
  ForeignKey,
  PrivacyMode,
  Relationship,
  SchemaInfo,
  SynthStrategy,
  TableSchema,
  TablesMap,
} from './types';

const EMAIL_RE = /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IBAN_RE = /^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/;
const CREDIT_CARD_RE = /^(?:\d[ \-]?){13,19}$/;
const SSN_DNI_RE = /^(?:\d{3}-\d{2}-\d{4}|\d{8}[A-Z]|[XYZ]\d{7}[A-Z])$/i;
const PHONE_RE = /^\+?\d[\d\s\-()]{6,18}\d$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?)?/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const PARTICLES = '(?:de|del|la|las|los|van|von|der|den|da|do|dos|das|y|i|di|du|le)';
const CAP_WORD = "[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’\\-]+";
const PERSON_NAME_SHAPE_RE = new RegExp(
  `^(?:${CAP_WORD}(?:\\s+(?:${PARTICLES}\\s+)?${CAP_WORD}){1,3}|${CAP_WORD},\\s+${CAP_WORD}(?:\\s+${CAP_WORD})?|[A-ZÀ-ÖØ-Þ]\\.\\s+${CAP_WORD}(?:\\s+${CAP_WORD})?)$`
);
const PERSON_NAME_NUM_RE = /^[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’\-]+(?:\s+[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’\-]+){1,3}\s+\d{1,5}$/;
const SAFE_SHORT_CODE_RE = /^(?:[A-Z]{2}|[A-Z0-9]*\d[A-Z0-9_\-+/]{0,3}|[A-Z][A-Z0-9_\-+/]{0,3}\d|(?:[Tt]ier|[Ll]evel|[Pp]lan|[Gg]rade|[Bb]and|[Cc]lass|[Pp]hase|[Ss]tep|[Qq])\s*[0-9]+)$/;

// Unanchored embedded PII scanners
const EMBED_EMAIL_RE = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
const EMBED_IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const EMBED_IBAN_RE = /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}\b/g;
const EMBED_SSN_DNI_RE = /\b(?:\d{3}-\d{2}-\d{4}|\d{8}[A-Z]|[XYZ]\d{7}[A-Z])\b/gi;
const EMBED_CARD_RE = /(?<!\d)(?:\d{4}[ \-]?){3}\d{1,4}(?!\d)/g;
const EMBED_PHONE_RE = /(?<![A-Za-z0-9])\+\d[\d\s\-()]{7,17}\d(?![A-Za-z0-9])|(?<![A-Za-z0-9])\d[\d\s\-()]{7,17}\d(?![A-Za-z0-9])/g;

export const PII_TYPES = new Set<DetectedType>([
  'email', 'phone', 'iban', 'credit_card', 'ssn_dni', 'ipv4',
  'full_name', 'suspected_person_name', 'address', 'free_text_pii',
]);
export const SENSITIVE_TEXT_TYPES = new Set<DetectedType>([
  'free_text', 'high_cardinality_text', 'ambiguous_string',
]);

const NON_PERSON_PHRASES = new Set([
  'in progress', 'closed won', 'closed lost', 'on hold', 'not started', 'pending review',
  'high priority', 'medium priority', 'low priority', 'credit card', 'debit card',
  'direct debit', 'bank transfer', 'wire transfer', 'apple pay', 'google pay',
  'new york', 'san francisco', 'los angeles', 'san diego', 'las vegas', 'north america',
  'south america', 'latin america', 'western europe', 'eastern europe', 'middle east',
  'united states', 'united kingdom', 'new zealand', 'costa rica', 'puerto rico',
  'saudi arabia', 'south africa', 'hong kong', 'sao paulo', 'buenos aires', 'rio de janeiro',
  'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday',
  'january', 'february', 'march', 'april', 'may', 'june', 'july', 'august',
  'september', 'october', 'november', 'december', 'free tier', 'starter plan',
  'growth plan', 'enterprise plan', 'self serve', 'mobile app', 'web app', 'social media',
  'paid search', 'organic search', 'email marketing', 'cold call', 'direct mail',
  'full time', 'part time', 'on site', 'hybrid work', 'open source', 'internal error',
  'bad request', 'not found', 'rate limited', 'no data', 'follow up', 'active user',
  'past due', 'trial expired', 'general medicine', 'internal medicine', 'urgent care',
  'emergency room', 'out patient', 'in patient', 'primary care', 'blood test',
  'lab work', 'physical therapy', 'dental care', 'eye exam', 'mental health',
]);

const NON_PERSON_TOKEN_WORDS = new Set([
  'progress', 'pending', 'closed', 'priority', 'card', 'debit', 'transfer', 'wire',
  'cash', 'invoice', 'payment', 'refund', 'plan', 'tier', 'basic', 'starter', 'growth',
  'enterprise', 'pro', 'premium', 'standard', 'trial', 'active', 'inactive', 'expired',
  'cancelled', 'canceled', 'approved', 'rejected', 'draft', 'sent', 'paid', 'unpaid',
  'overdue', 'partial', 'online', 'offline', 'retail', 'wholesale', 'direct', 'organic',
  'referral', 'partner', 'channel', 'web', 'mobile', 'desktop', 'android', 'ios',
  'windows', 'linux', 'macos', 'chrome', 'safari', 'firefox', 'america', 'europe',
  'asia', 'africa', 'oceania', 'north', 'south', 'east', 'west', 'central',
  'search', 'media', 'marketing', 'inbound', 'outbound', 'error', 'warning', 'info',
  'success', 'failed', 'unknown', 'other', 'none', 'service', 'product', 'system',
  'account', 'loan', 'mortgage', 'savings', 'checking', 'credit', 'deposit', 'withdrawal',
  'medicine', 'clinic', 'hospital', 'care', 'therapy', 'exam', 'lab', 'surgery',
  'cardiology', 'neurology', 'pediatrics', 'oncology', 'orthopedics', 'radiology',
  'dept', 'department', 'team', 'unit', 'branch', 'store', 'warehouse', 'office',
  'states', 'kingdom', 'republic', 'island', 'islands', 'city', 'county', 'state',
]);

const NAME_HINTS = new Set([
  'full_name', 'fullname', 'first_name', 'last_name', 'surname', 'name',
  'nombre', 'nombre_completo', 'apellido', 'apellidos', 'titular', 'contacto',
  'nom', 'prenom', 'vorname', 'nachname', 'nome', 'cognome', 'sobrenome',
  'patient_name', 'employee_name', 'customer_name', 'client_name', 'owner_name',
]);
const NAME_SUFFIXES = ['_name', 'fullname', '_nombre', '_apellido', '_prenom', '_vorname', '_nachname', '_nome', '_cognome'];
const NON_PERSON_WORDS = [
  'company', 'clinic', 'product', 'project', 'service', 'table', 'file', 'brand',
  'org', 'dept', 'team', 'city', 'country', 'plan', 'tier', 'stage', 'status',
];
const EMAIL_HINTS = ['email', 'e_mail', 'mail', 'correo', 'courriel'];
const PHONE_HINTS = ['phone', 'mobile', 'tel', 'cell', 'telefono', 'movil', 'celular', 'telefon', 'handy'];
const ADDRESS_HINTS = ['address', 'street', 'postal', 'zip_code', 'direccion', 'domicilio', 'calle', 'adresse', 'strasse', 'indirizzo', 'endereco', 'morada'];
const SSN_HINTS = ['ssn', 'dni', 'nie', 'nif', 'cif', 'curp', 'rfc', 'cpf', 'cnpj', 'nin', 'nir', 'national_id', 'tax_id', 'passport', 'pasaporte'];
const IBAN_HINTS = ['iban', 'bank_account', 'routing', 'cuenta_bancaria'];
const CC_HINTS = ['card_number', 'credit_card', 'cc_num', 'tarjeta', 'pan'];
const FREE_TEXT_HINTS = [
  'observaciones', 'observacion', 'notas', 'nota', 'notes', 'note',
  'comments', 'comment', 'comentarios', 'comentario', 'commentaires',
  'bemerkungen', 'notizen', 'description', 'descripcion', 'remarks',
  'memo', 'message', 'mensaje', 'bio', 'summary', 'resumen',
  'details', 'detalles', 'body', 'text', 'texto', 'feedback',
  'reason', 'motivo', 'observacoes', 'osservazioni',
];
const QUASI_ID_HINTS = [
  'dob', 'birth_date', 'birthdate', 'fecha_nacimiento', 'nacimiento',
  'postal_code', 'zip', 'zip_code', 'codigo_postal', 'cp',
  'ip_address', 'device_id', 'user_agent', 'age', 'edad', 'gender', 'sexo', 'alter',
];
const SAFE_CATEGORICAL_HINTS = new Set([
  'status', 'state', 'tier', 'plan', 'plan_type', 'country', 'country_code',
  'currency', 'channel', 'segment', 'region', 'department', 'dept', 'category',
  'subcategory', 'priority', 'severity', 'type', 'kind', 'grade', 'quarter',
  'method', 'payment_method', 'stage', 'level', 'device', 'browser', 'os',
  'platform', 'language', 'locale', 'industry', 'vertical', 'specialty',
  'diagnosis_code', 'account_type', 'tx_type', 'outcome', 'result', 'gender',
  'sex', 'role_type', 'risk_band', 'risk_level', 'subscription_tier',
  'billing_cycle', 'environment', 'env', 'source', 'medium', 'unit', 'currency_code',
  'visit_type', 'claim_status', 'tx_status', 'order_status', 'payment_status',
  'estado', 'pais', 'moneda', 'canal', 'segmento', 'categoria', 'prioridad',
  'tipo', 'metodo', 'metodo_pago', 'nivel', 'idioma', 'especialidad',
  'card_brand', 'insurance', 'insurance_type', 'product_category', 'product_line',
  'merchant_category', 'shipping_method', 'device_type', 'signup_channel',
  'cohort', 'bucket', 'group_band', 'age_group', 'age_band',
]);
const BOOL_TOKENS = new Set(['true', 'false', 'yes', 'no', 'si', 'sí', '1', '0']);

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
  return Number.isFinite(Number(s));
}

function isHeaderMatch(lowName: string, hints: string[]): boolean {
  const tokens = lowName.split(/[^a-z0-9]+/).filter(Boolean);
  return hints.some((h) => lowName.includes(h) && (h.length >= 4 || tokens.includes(h)));
}

export function isSafeCategoricalHeader(name: string): boolean {
  const low = name.toLowerCase().trim();
  if (SAFE_CATEGORICAL_HINTS.has(low)) return true;
  const tokens = low.split(/[^a-z0-9]+/).filter(Boolean);
  const blocked = ['owner', 'manager', 'agent', 'rep', 'user', 'person', 'staff', 'emp', 'cust', 'client', 'patient', 'doctor', 'name', 'nombre'];
  return tokens.length > 0 && SAFE_CATEGORICAL_HINTS.has(tokens[tokens.length - 1]) && !blocked.some((w) => low.includes(w));
}

export function isSafeShortCode(uniqueValues: string[]): boolean {
  if (!uniqueValues.length) return false;
  const hits = uniqueValues.filter((v) => SAFE_SHORT_CODE_RE.test(v.trim())).length;
  return hits / uniqueValues.length >= 0.9;
}

export function looksLikePersonNameOrEntity(uniqueValues: string[]): { match: boolean; ratio: number } {
  const cleaned = uniqueValues.map((v) => v.trim()).filter(Boolean);
  if (!cleaned.length) return { match: false, ratio: 0 };
  let hits = 0;
  for (const val of cleaned) {
    const low = val.toLowerCase();
    if (NON_PERSON_PHRASES.has(low)) continue;
    if (/\d/.test(val)) {
      if (PERSON_NAME_NUM_RE.test(val)) {
        const words = val.toLowerCase().split(/[^a-zà-öø-ÿ]+/).filter(Boolean);
        if (!words.some((w) => NON_PERSON_TOKEN_WORDS.has(w))) hits++;
      }
      continue;
    }
    if (/[@/\\_:;=$%#]/.test(val)) continue;
    const words = val.toLowerCase().split(/[^a-zà-öø-ÿ]+/).filter(Boolean);
    if (words.length < 2 || words.length > 5) continue;
    if (words.some((w) => NON_PERSON_TOKEN_WORDS.has(w))) continue;
    if (PERSON_NAME_SHAPE_RE.test(val)) hits++;
  }
  const ratio = hits / cleaned.length;
  return { match: ratio >= 0.6, ratio: Math.round(ratio * 1000) / 1000 };
}

export function extractEmbeddedPiiTokens(text: string): string[] {
  if (!text) return [];
  const sNoDates = text.replace(/\b\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?)?\b/g, ' ');
  const hits: string[] = [];
  for (const re of [EMBED_EMAIL_RE, EMBED_IPV4_RE, EMBED_IBAN_RE, EMBED_SSN_DNI_RE, EMBED_CARD_RE]) {
    re.lastIndex = 0;
    const matches = sNoDates.match(re);
    if (matches) {
      for (const m of matches) hits.push(m.trim().toLowerCase());
    }
  }
  EMBED_PHONE_RE.lastIndex = 0;
  const phoneMatches = sNoDates.match(EMBED_PHONE_RE);
  if (phoneMatches) {
    for (const pm of phoneMatches) {
      const digits = (pm.match(/\d/g) ?? []).length;
      if (digits >= 9 && (pm.includes('+') || pm.includes('-') || pm.includes('(') || pm.includes(' '))) {
        hits.push(pm.trim().toLowerCase());
      }
    }
  }
  return hits;
}

export function classifyColumn(
  name: string,
  rawValues: Array<string | number | boolean | null>,
  options: { privacyMode?: PrivacyMode; allowVerbatim?: boolean } = {}
): ColumnProfile {
  const privacyMode = options.privacyMode ?? 'strict';
  const allowVerbatim = options.allowVerbatim ?? false;
  const nonNull = rawValues
    .filter((v) => v !== null && v !== undefined && String(v).trim() !== '')
    .map((v) => String(v).trim());
  const total = Math.max(rawValues.length, 1);
  const nullRate = 1 - nonNull.length / total;
  const sample = nonNull.slice(0, 300);
  const uniqueVals = [...new Set(nonNull)].sort();
  const lowName = name.toLowerCase().trim();
  const distinctCount = uniqueVals.length;
  const distinctRatio = distinctCount / Math.max(nonNull.length, 1);
  const isUnique = nonNull.length > 0 && distinctCount === nonNull.length;
  const avgLen = sample.reduce((a, s) => a + s.length, 0) / Math.max(sample.length, 1);
  const avgWords = sample.reduce((a, s) => a + s.split(/\s+/).length, 0) / Math.max(sample.length, 1);
  const tokens = lowName.split(/[^a-z0-9]+/).filter(Boolean);
  const isQuasiId = QUASI_ID_HINTS.some((h) => h === lowName || (h.length >= 4 && lowName.includes(h)) || tokens.includes(h));

  let detectedType: DetectedType = 'categorical';
  let confidence = 0.75;
  let strategy: SynthStrategy = 'empirical_category';
  let isInt = false;
  let containsEmbeddedPii = false;
  let needsReview = false;
  let reviewReason = '';
  let safeEnum = false;

  if (!sample.length) {
    return {
      name,
      detected_type: 'categorical',
      is_pii: false,
      is_sensitive_text: false,
      contains_embedded_pii: false,
      quasi_identifier: isQuasiId,
      needs_review: false,
      review_reason: '',
      safe_enum: true,
      confidence: 0.5,
      null_rate: 1,
      distinct_count: 0,
      is_unique: false,
      is_int: false,
      strategy: 'empirical_category',
    };
  }

  // 1) High-precision anchored types & multilingual header hints
  const emailR = matchRatio(sample, EMAIL_RE);
  if (emailR >= 0.7 || (isHeaderMatch(lowName, EMAIL_HINTS) && emailR >= 0.3)) {
    detectedType = 'email'; confidence = Math.max(0.95, emailR); strategy = 'synthetic_pii';
  } else if (matchRatio(sample, IPV4_RE) >= 0.7) {
    detectedType = 'ipv4'; confidence = matchRatio(sample, IPV4_RE); strategy = 'synthetic_pii';
  } else if (
    matchRatio(sample.map((s) => s.replace(/\s+/g, '')), IBAN_RE) >= 0.7 ||
    (isHeaderMatch(lowName, IBAN_HINTS) && matchRatio(sample.map((s) => s.replace(/\s+/g, '')), IBAN_RE) >= 0.3)
  ) {
    detectedType = 'iban'; confidence = 0.96; strategy = 'synthetic_pii';
  } else if (matchRatio(sample, CREDIT_CARD_RE) >= 0.7 && isHeaderMatch(lowName, CC_HINTS)) {
    detectedType = 'credit_card'; confidence = 0.95; strategy = 'synthetic_pii';
  } else if (
    matchRatio(sample, SSN_DNI_RE) >= 0.65 ||
    (isHeaderMatch(lowName, SSN_HINTS) && matchRatio(sample, SSN_DNI_RE) >= 0.3)
  ) {
    detectedType = 'ssn_dni'; confidence = 0.95; strategy = 'synthetic_pii';
  } else if (matchRatio(sample, UUID_RE) >= 0.8) {
    detectedType = 'uuid_id'; confidence = 0.99; strategy = 'synthetic_id';
  } else if (matchRatio(sample, ISO_DATE_RE) >= 0.75) {
    detectedType = 'date'; confidence = matchRatio(sample, ISO_DATE_RE); strategy = 'empirical_date';
  } else if (
    matchRatio(sample, PHONE_RE) >= 0.7 &&
    !lowName.includes('date') && !lowName.includes('dob') && !lowName.includes('fecha') &&
    (isHeaderMatch(lowName, PHONE_HINTS) || sample.slice(0, 10).some((s) => s.includes('+') || (s.match(/-/g) ?? []).length >= 2))
  ) {
    detectedType = 'phone'; confidence = matchRatio(sample, PHONE_RE); strategy = 'synthetic_pii';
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

  if (detectedType === 'categorical') {
    const allBool = sample.every((s) => BOOL_TOKENS.has(s.toLowerCase()));
    const hasWordBool = sample.some((s) => ['true', 'false', 'yes', 'no', 'si', 'sí'].includes(s.toLowerCase()));
    if (allBool && hasWordBool && new Set(sample.map((s) => s.toLowerCase())).size <= 2) {
      detectedType = 'boolean'; confidence = 0.98; strategy = 'empirical_category'; safeEnum = true;
    }
  }

  if (detectedType === 'categorical' && (lowName.endsWith('_id') || lowName === 'id') && distinctRatio >= 0.3) {
    detectedType = 'uuid_id'; confidence = 0.95; strategy = 'synthetic_id';
  }

  // 2) Explicit multilingual person name & address hints
  if (
    detectedType === 'categorical' &&
    !NON_PERSON_WORDS.some((w) => lowName.includes(w)) &&
    (NAME_HINTS.has(lowName) || (NAME_SUFFIXES.some((sfx) => lowName.endsWith(sfx)) && distinctRatio > 0.25))
  ) {
    detectedType = 'full_name'; confidence = 0.90; strategy = 'synthetic_pii';
  }
  if (detectedType === 'categorical' && isHeaderMatch(lowName, ADDRESS_HINTS)) {
    detectedType = 'address'; confidence = 0.88; strategy = 'synthetic_pii';
  }

  // 3) Unanchored embedded-PII scan across EVERY remaining string column
  if (detectedType === 'categorical') {
    if (nonNull.some((s) => extractEmbeddedPiiTokens(s).length > 0)) {
      containsEmbeddedPii = true;
      detectedType = 'free_text_pii';
      confidence = 0.94;
      strategy = 'redact_free_text';
    }
  }

  // 4) Structural free-text & unknown high-cardinality guard
  if (detectedType === 'categorical') {
    if (isHeaderMatch(lowName, FREE_TEXT_HINTS) || avgLen >= 28 || avgWords >= 3.5) {
      detectedType = 'free_text';
      confidence = 0.86;
      strategy = 'redact_free_text';
    } else if (distinctCount > 12 && distinctRatio >= 0.35) {
      const pCheck = looksLikePersonNameOrEntity(uniqueVals);
      if (pCheck.match) {
        detectedType = 'full_name';
        confidence = Math.round((0.75 + 0.2 * pCheck.ratio) * 1000) / 1000;
        strategy = 'synthetic_pii';
      } else {
        detectedType = 'high_cardinality_text';
        confidence = 0.82;
        strategy = 'synthetic_token';
      }
    }
  }

  // 5) Content-driven low/medium-cardinality person-name detector (header-agnostic & unconditional!)
  if (detectedType === 'categorical' && !allowVerbatim) {
    const isSafeHdr = isSafeCategoricalHeader(name);
    const isShort = isSafeShortCode(uniqueVals);
    const pCheck = looksLikePersonNameOrEntity(uniqueVals);
    if (pCheck.match) {
      detectedType = 'suspected_person_name';
      confidence = Math.round((0.78 + 0.18 * pCheck.ratio) * 1000) / 1000;
      strategy = 'pseudonym_category';
      needsReview = true;
      reviewReason = `${Math.round(pCheck.ratio * 100)}% of distinct values match person-name patterns (${distinctCount} unique value(s)); pseudonymized 1:1 to preserve frequencies with 0% reuse.`;
    } else if (isSafeHdr || isShort) {
      safeEnum = true;
      strategy = 'empirical_category';
    } else {
      detectedType = 'ambiguous_string';
      confidence = 0.65;
      needsReview = true;
      if (privacyMode === 'strict') {
        strategy = 'pseudonym_category';
        reviewReason = 'Unreviewed low/medium-cardinality text column — pseudonymized 1:1 by default in strict mode (approve verbatim to opt in).';
      } else {
        strategy = 'empirical_category';
        reviewReason = 'Unreviewed text column copied verbatim in balanced mode — verify no names or identifiers exist.';
      }
    }
  } else if (detectedType === 'categorical' && allowVerbatim) {
    safeEnum = true;
    strategy = 'empirical_category';
  }

  return {
    name,
    detected_type: detectedType,
    is_pii: PII_TYPES.has(detectedType),
    is_sensitive_text: SENSITIVE_TEXT_TYPES.has(detectedType),
    contains_embedded_pii: containsEmbeddedPii,
    quasi_identifier: isQuasiId,
    needs_review: needsReview,
    review_reason: reviewReason,
    safe_enum: safeEnum,
    confidence: Math.round(confidence * 1000) / 1000,
    null_rate: Math.round(nullRate * 10000) / 10000,
    distinct_count: distinctCount,
    is_unique: isUnique,
    is_int: isInt,
    strategy,
  };
}

export function detectSchemaAndRelationships(
  tables: TablesMap,
  options: { privacyMode?: PrivacyMode; allowVerbatimColumns?: string[] | Set<string> } = {}
): SchemaInfo {
  const privacyMode = options.privacyMode ?? 'strict';
  const allowSet = new Set(
    [...(options.allowVerbatimColumns ?? [])].map((c) => c.toLowerCase().trim()).filter(Boolean)
  );
  const schemas: Record<string, TableSchema> = {};
  const pkCandidates: Record<string, { table: string; vals: Set<string> }> = {};

  for (const [tname, rows] of Object.entries(tables)) {
    const cols = rows.length ? Object.keys(rows[0]) : [];
    const colProfiles = cols.map((c) => {
      const fullKey = `${tname}.${c}`.toLowerCase();
      const allow = allowSet.has(c.toLowerCase().trim()) || allowSet.has(fullKey);
      return classifyColumn(c, rows.map((r) => r[c] ?? null), { privacyMode, allowVerbatim: allow });
    });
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
        cp.needs_review = false;
        cp.review_reason = '';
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

  return {
    tables: schemas,
    relationships,
    privacy_mode: privacyMode,
    allow_verbatim_columns: [...allowSet].sort(),
  };
}
