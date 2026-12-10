CREATE TABLE IF NOT EXISTS cve (
    cve_id                          TEXT PRIMARY KEY,
    title                           TEXT NOT NULL DEFAULT '',
    description                     TEXT NOT NULL DEFAULT '',
    published_date                  TEXT,
    last_modified_date              TEXT,
    cvss_score                      REAL,
    cvss_severity                   TEXT,
    cvss_vector                     TEXT,
    epss_score                      REAL,
    epss_percentile                 REAL,
    kev                             INTEGER NOT NULL DEFAULT 0,
    kev_due_date                    TEXT,
    kev_known_ransomware_campaign_use TEXT,
    kev_required_action             TEXT,
    references_json                 TEXT NOT NULL DEFAULT '[]',
    sources_json                    TEXT NOT NULL DEFAULT '[]',
    public_exploit_available        INTEGER NOT NULL DEFAULT 0,
    poc_count                       INTEGER NOT NULL DEFAULT 0,
    updated_at                      TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS cve_fts USING fts5(
    cve_id,
    title,
    description,
    references_json,
    content=cve,
    content_rowid=rowid
);

CREATE TRIGGER IF NOT EXISTS cve_ai AFTER INSERT ON cve BEGIN
    INSERT INTO cve_fts(rowid, cve_id, title, description, references_json)
    VALUES (new.rowid, new.cve_id, new.title, new.description, new.references_json);
END;

CREATE TRIGGER IF NOT EXISTS cve_au AFTER UPDATE ON cve BEGIN
    INSERT INTO cve_fts(cve_fts, rowid, cve_id, title, description, references_json)
    VALUES ('delete', old.rowid, old.cve_id, old.title, old.description, old.references_json);
    INSERT INTO cve_fts(rowid, cve_id, title, description, references_json)
    VALUES (new.rowid, new.cve_id, new.title, new.description, new.references_json);
END;

CREATE TRIGGER IF NOT EXISTS cve_ad AFTER DELETE ON cve BEGIN
    INSERT INTO cve_fts(cve_fts, rowid, cve_id, title, description, references_json)
    VALUES ('delete', old.rowid, old.cve_id, old.title, old.description, old.references_json);
END;

CREATE TABLE IF NOT EXISTS sync_state (
    source          TEXT PRIMARY KEY,
    last_sync       TEXT,
    records_synced  INTEGER NOT NULL DEFAULT 0
);
