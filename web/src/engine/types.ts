export type DataRow = Record<string, string | number | boolean | null>;
export type TablesMap = Record<string, DataRow[]>;

export type PrivacyMode = 'strict' | 'balanced';

export type DetectedType =
  | 'email'
  | 'phone'
  | 'iban'
  | 'credit_card'
  | 'ssn_dni'
  | 'ipv4'
  | 'full_name'
  | 'suspected_person_name'
  | 'ambiguous_string'
  | 'address'
  | 'free_text_pii'
  | 'free_text'
  | 'high_cardinality_text'
  | 'uuid_id'
  | 'date'
  | 'numeric'
  | 'boolean'
  | 'categorical';

export type SynthStrategy =
  | 'synthetic_pii'
  | 'pseudonym_category'
  | 'redact_free_text'
  | 'synthetic_token'
  | 'gaussian_copula'
  | 'empirical_category'
  | 'empirical_date'
  | 'synthetic_id'
  | 'keep_fk'
  | 'hash'
  | 'drop';

export interface ColumnProfile {
  name: string;
  detected_type: DetectedType;
  is_pii: boolean;
  is_sensitive_text?: boolean;
  contains_embedded_pii?: boolean;
  quasi_identifier?: boolean;
  needs_review?: boolean;
  review_reason?: string;
  safe_enum?: boolean;
  confidence: number;
  null_rate: number;
  distinct_count: number;
  is_unique: boolean;
  is_int: boolean;
  strategy: SynthStrategy;
  fk_target?: string;
}

export interface ForeignKey {
  column: string;
  parent_table: string;
  parent_column: string;
}

export interface TableSchema {
  row_count: number;
  primary_key: string | null;
  columns: ColumnProfile[];
  foreign_keys: ForeignKey[];
}

export interface Relationship {
  child_table: string;
  child_column: string;
  parent_table: string;
  parent_column: string;
}

export interface SchemaInfo {
  tables: Record<string, TableSchema>;
  relationships: Relationship[];
  privacy_mode?: PrivacyMode;
  allow_verbatim_columns?: string[];
}

export interface TableAuditReport {
  real_rows: number;
  synth_rows: number;
  exact_row_leaks: number;
  pii_token_leaks: number;
  verbatim_text_reuses: number;
  suspected_entity_reuses: number;
  column_fidelity: Record<string, number>;
  numeric_columns: string[];
  real_correlations: Record<string, number>;
  synth_correlations: Record<string, number>;
}

export interface AuditReport {
  summary: {
    exact_row_leakage_pct: number;
    pii_token_leakage_pct: number;
    verbatim_text_reuse_pct: number;
    suspected_entity_reuse_pct: number;
    statistical_fidelity_pct: number;
    correlation_preservation_pct: number;
    fk_integrity_pct: number;
    median_dcr: number;
    total_synth_rows: number;
    quasi_identifier_columns: string[];
    unreviewed_verbatim_columns: string[];
    ambiguous_columns_protected: string[];
    warnings: string[];
    pass_privacy: boolean;
    pass_integrity: boolean;
    formal_dp: boolean;
  };
  tables: Record<string, TableAuditReport>;
}
