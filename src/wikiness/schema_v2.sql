
CREATE TABLE sources (
    source_id TEXT PRIMARY KEY NOT NULL,
    provider TEXT NOT NULL,
    descriptor_version INTEGER NOT NULL CHECK (descriptor_version >= 1)
);

CREATE TABLE sync_runs (
    run_id INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sources,
    scope TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('planned','running','interrupted','partial','succeeded','failed','skipped','unchanged')),
    started_at TEXT,
    finished_at TEXT,
    counts_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(counts_json)),
    diagnostic_code TEXT,
    UNIQUE (run_id, source_id),
    UNIQUE (run_id, source_id, scope)
);
CREATE UNIQUE INDEX one_running_scope ON sync_runs(source_id, scope)
    WHERE status = 'running';

CREATE TABLE sync_state (
    source_id TEXT NOT NULL REFERENCES sources,
    scope TEXT NOT NULL,
    contract_version INTEGER NOT NULL CHECK (contract_version >= 1),
    checkpoint_json TEXT NOT NULL CHECK (json_valid(checkpoint_json)),
    run_id INTEGER NOT NULL,
    PRIMARY KEY (source_id, scope),
    FOREIGN KEY (run_id, source_id, scope) REFERENCES sync_runs(run_id, source_id, scope)
);

CREATE TABLE source_records (
    record_id INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sources,
    external_id TEXT NOT NULL CHECK (length(external_id) > 0),
    UNIQUE (source_id, external_id),
    UNIQUE (record_id, source_id)
);

CREATE TABLE source_revisions (
    revision_id INTEGER PRIMARY KEY,
    record_id INTEGER NOT NULL,
    source_id TEXT NOT NULL,
    run_id INTEGER NOT NULL,
    upstream_revision TEXT NOT NULL DEFAULT '',
    normalized_sha256 TEXT NOT NULL CHECK (
        length(normalized_sha256) = 64 AND normalized_sha256 NOT GLOB '*[^0-9a-f]*'),
    origin_url TEXT,
    published_at TEXT,
    upstream_modified_at TEXT,
    observed_at TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    UNIQUE (record_id, upstream_revision, normalized_sha256),
    UNIQUE (record_id, revision_id),
    FOREIGN KEY (record_id, source_id) REFERENCES source_records(record_id, source_id),
    FOREIGN KEY (run_id, source_id) REFERENCES sync_runs(run_id, source_id)
);
CREATE INDEX revisions_by_run ON source_revisions(run_id);

CREATE TABLE record_heads (
    record_id INTEGER PRIMARY KEY REFERENCES source_records,
    revision_id INTEGER NOT NULL,
    FOREIGN KEY (record_id, revision_id) REFERENCES source_revisions(record_id, revision_id)
);

CREATE TABLE sync_snapshots (
    snapshot_id INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sources,
    scope TEXT NOT NULL,
    upstream_generation TEXT NOT NULL,
    run_id INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('building','verified','abandoned')),
    UNIQUE (source_id, scope, upstream_generation),
    UNIQUE (snapshot_id, source_id),
    UNIQUE (snapshot_id, source_id, scope, state),
    FOREIGN KEY (run_id, source_id, scope) REFERENCES sync_runs(run_id, source_id, scope)
);

CREATE TABLE snapshot_records (
    snapshot_id INTEGER NOT NULL,
    source_id TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    revision_id INTEGER NOT NULL,
    PRIMARY KEY (snapshot_id, record_id),
    FOREIGN KEY (snapshot_id, source_id) REFERENCES sync_snapshots(snapshot_id, source_id),
    FOREIGN KEY (record_id, source_id) REFERENCES source_records(record_id, source_id),
    FOREIGN KEY (record_id, revision_id) REFERENCES source_revisions(record_id, revision_id)
);

CREATE TABLE snapshot_heads (
    source_id TEXT NOT NULL REFERENCES sources,
    scope TEXT NOT NULL,
    snapshot_id INTEGER NOT NULL,
    snapshot_state TEXT NOT NULL DEFAULT 'verified' CHECK (snapshot_state = 'verified'),
    PRIMARY KEY (source_id, scope),
    FOREIGN KEY (snapshot_id, source_id, scope, snapshot_state)
        REFERENCES sync_snapshots(snapshot_id, source_id, scope, state)
);

CREATE TABLE observations (
    observation_id INTEGER PRIMARY KEY,
    revision_id INTEGER NOT NULL REFERENCES source_revisions,
    fact_key TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN
        ('text','cvss','epss','kev','cwe','reference','advisory','version','remediation','alias')),
    issuer TEXT NOT NULL,
    UNIQUE (revision_id, fact_key)
);

CREATE TABLE vulnerabilities (
    vuln_id TEXT PRIMARY KEY NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE observation_targets (
    observation_id INTEGER NOT NULL REFERENCES observations,
    anchor_id TEXT NOT NULL REFERENCES vulnerabilities,
    PRIMARY KEY (observation_id, anchor_id)
);
CREATE INDEX observations_by_anchor ON observation_targets(anchor_id, observation_id);

CREATE TABLE observation_events (
    event_id INTEGER PRIMARY KEY,
    observation_id INTEGER NOT NULL REFERENCES observations,
    evidence_revision_id INTEGER NOT NULL REFERENCES source_revisions,
    state TEXT NOT NULL CHECK (state IN
        ('active','superseded','withdrawn','rejected','disputed')),
    effective_at TEXT NOT NULL,
    UNIQUE (observation_id, evidence_revision_id, state, effective_at)
);
CREATE INDEX observation_lifecycle ON observation_events(observation_id, effective_at, event_id);

CREATE TABLE identifiers (
    identifier_id INTEGER PRIMARY KEY,
    namespace TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    anchor_id TEXT NOT NULL REFERENCES vulnerabilities,
    UNIQUE (namespace, normalized_value)
);

CREATE TABLE alias_claims (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    left_id INTEGER NOT NULL REFERENCES identifiers,
    right_id INTEGER NOT NULL REFERENCES identifiers CHECK (right_id <> left_id),
    relation TEXT NOT NULL CHECK (relation IN ('equivalent','distinct','related'))
);
CREATE INDEX alias_by_left ON alias_claims(left_id, right_id);
CREATE INDEX alias_by_right ON alias_claims(right_id, left_id);

CREATE TABLE identity_operations (
    operation_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('confirm','conflict','merge','split','retract','undo')),
    actor TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL,
    reverses_id INTEGER REFERENCES identity_operations
);
CREATE TABLE identity_evidence (
    operation_id INTEGER NOT NULL REFERENCES identity_operations,
    claim_id INTEGER NOT NULL REFERENCES alias_claims(observation_id),
    PRIMARY KEY (operation_id, claim_id)
);
CREATE TABLE identity_moves (
    operation_id INTEGER NOT NULL REFERENCES identity_operations,
    anchor_id TEXT NOT NULL REFERENCES vulnerabilities,
    old_root TEXT NOT NULL REFERENCES vulnerabilities,
    new_root TEXT NOT NULL REFERENCES vulnerabilities CHECK (new_root <> old_root),
    PRIMARY KEY (operation_id, anchor_id)
);
CREATE TABLE canonical_memberships (
    anchor_id TEXT PRIMARY KEY NOT NULL REFERENCES vulnerabilities,
    root_id TEXT NOT NULL REFERENCES vulnerabilities
);
CREATE INDEX members_by_root ON canonical_memberships(root_id, anchor_id);

CREATE TABLE text_facts (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    field TEXT NOT NULL CHECK (field IN ('title','description')),
    language TEXT NOT NULL,
    value TEXT NOT NULL
);
CREATE TABLE cvss_metrics (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    version TEXT NOT NULL CHECK (version IN ('2.0','3.0','3.1','4.0')),
    score REAL NOT NULL CHECK (score >= 0 AND score <= 10),
    severity TEXT,
    vector TEXT
);
CREATE TABLE epss_history (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    score_date TEXT NOT NULL,
    score REAL NOT NULL CHECK (score >= 0 AND score <= 1),
    percentile REAL CHECK (percentile >= 0 AND percentile <= 1),
    model_version TEXT
);
CREATE INDEX epss_by_date ON epss_history(score_date, observation_id);
CREATE TABLE kev_entries (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    catalog_date TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('confirmed','removed','unknown')),
    due_date TEXT
);
CREATE TABLE weaknesses (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    cwe_id TEXT NOT NULL
);
CREATE INDEX observations_by_cwe ON weaknesses(cwe_id);
CREATE TABLE documentary_references (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    ref_type TEXT NOT NULL,
    url TEXT NOT NULL CHECK (url LIKE 'https://%')
);

CREATE TABLE vendors (
    vendor_id INTEGER PRIMARY KEY,
    normalized_key TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL
);
CREATE TABLE products (
    product_id INTEGER PRIMARY KEY,
    vendor_id INTEGER REFERENCES vendors,
    namespace TEXT NOT NULL,
    normalized_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    UNIQUE (namespace, normalized_key)
);
CREATE INDEX products_by_vendor ON products(vendor_id);
CREATE TABLE advisories (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    advisory_id TEXT NOT NULL,
    title TEXT NOT NULL,
    revision_label TEXT
);
CREATE TABLE version_facts (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    product_id INTEGER NOT NULL REFERENCES products,
    advisory_fact_id INTEGER REFERENCES advisories(observation_id),
    channel TEXT,
    scheme TEXT NOT NULL,
    range_json TEXT NOT NULL CHECK (json_valid(range_json)),
    status TEXT NOT NULL CHECK (status IN ('affected','not_affected','fixed','unknown'))
);
CREATE INDEX versions_by_product ON version_facts(product_id, channel, scheme);
CREATE TABLE remediations (
    observation_id INTEGER PRIMARY KEY REFERENCES observations,
    product_id INTEGER NOT NULL REFERENCES products,
    advisory_fact_id INTEGER REFERENCES advisories(observation_id),
    recommendation TEXT NOT NULL
);

CREATE TABLE canonical_projections (
    root_id TEXT NOT NULL REFERENCES vulnerabilities,
    policy_version TEXT NOT NULL,
    field_key TEXT NOT NULL,
    observation_id INTEGER NOT NULL REFERENCES observations,
    PRIMARY KEY (root_id, policy_version, field_key)
);
CREATE INDEX projected_observations ON canonical_projections(observation_id);

CREATE TABLE search_documents (
    search_id INTEGER PRIMARY KEY,
    root_id TEXT NOT NULL UNIQUE REFERENCES vulnerabilities,
    title TEXT NOT NULL,
    aliases TEXT NOT NULL,
    products TEXT NOT NULL,
    description TEXT NOT NULL
);
CREATE VIRTUAL TABLE vulnerability_fts USING fts5(
    title, aliases, products, description, content='search_documents', content_rowid='search_id'
);
CREATE TRIGGER search_insert AFTER INSERT ON search_documents BEGIN
    INSERT INTO vulnerability_fts(rowid,title,aliases,products,description)
        VALUES(new.search_id,new.title,new.aliases,new.products,new.description);
END;
CREATE TRIGGER search_delete AFTER DELETE ON search_documents BEGIN
    INSERT INTO vulnerability_fts(vulnerability_fts,rowid,title,aliases,products,description)
        VALUES('delete',old.search_id,old.title,old.aliases,old.products,old.description);
END;
CREATE TRIGGER search_update AFTER UPDATE ON search_documents BEGIN
    INSERT INTO vulnerability_fts(vulnerability_fts,rowid,title,aliases,products,description)
        VALUES('delete',old.search_id,old.title,old.aliases,old.products,old.description);
    INSERT INTO vulnerability_fts(rowid,title,aliases,products,description)
        VALUES(new.search_id,new.title,new.aliases,new.products,new.description);
END;

CREATE TABLE quarantine_entries (
    quarantine_id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES sync_runs,
    source_locator TEXT,
    digest TEXT NOT NULL,
    diagnostic_code TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    UNIQUE (run_id, digest, diagnostic_code)
);

-- One aggregate observation per historical row. The original columns and
-- coarse sources remain in cve. Never attribute a field to a named provider.
CREATE TABLE legacy_rows (
    legacy_rowid INTEGER PRIMARY KEY,
    cve_id TEXT NOT NULL UNIQUE REFERENCES cve(cve_id),
    observation_id INTEGER NOT NULL UNIQUE REFERENCES observations,
    backup_sha256 TEXT NOT NULL CHECK (length(backup_sha256) = 64)
);
PRAGMA user_version=2;
