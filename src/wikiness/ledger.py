"""Transactional attribution for normalized, local V2 observations.

No transport or implicit identity inference. A decision needs a named reviewer.
The caller supplies the approved issuer order, independent of document content.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from urllib.parse import urlsplit
from contextlib import contextmanager
from datetime import date, datetime, timezone

POLICY = "attribution-v1"
FIXTURE_PROVIDER = "wikiness:fixture-v1"


def _now():
    return datetime.now(timezone.utc).isoformat()


def _text(value):
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError("Nonempty text required")
    return value


def _identifier(pair):
    namespace, value = pair
    namespace = _text(namespace).upper()
    raw = _text(value)
    return namespace, raw.upper() if namespace in {"CVE", "GHSA"} else raw


class Ledger:
    def __init__(self, db: sqlite3.Connection, *, cvss_order: tuple[str, ...]):
        if db.in_transaction or db.execute("PRAGMA user_version").fetchone()[0] != 2:
            raise ValueError("An idle V2 connection is required")
        db.execute("PRAGMA foreign_keys=ON")
        self.db = db
        issuers = tuple(_text(issuer) for issuer in cvss_order)
        if len(set(issuers)) != len(issuers):
            raise ValueError("Duplicate issuer in projection policy")
        self.order = {issuer: n for n, issuer in enumerate(issuers)}
        self.policy = POLICY + ":" + json.dumps(list(self.order), separators=(",", ":"))

    @contextmanager
    def _transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self.db.execute("SELECT 1 FROM canonical_projections WHERE policy_version != ? LIMIT 1",
                               (self.policy,)).fetchone():
                raise ValueError("Existing projection policy requires explicit conversion")
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _anchor(self, pair, now):
        namespace, value = _identifier(pair)
        found = self.db.execute("SELECT identifier_id,anchor_id FROM identifiers "
                                "WHERE namespace=? AND normalized_value=?", (namespace, value)).fetchone()
        if found:
            return tuple(found)
        anchor = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([namespace, value])).hex
        self.db.execute("INSERT INTO vulnerabilities VALUES(?,?)", (anchor, now))
        self.db.execute("INSERT INTO canonical_memberships VALUES(?,?)", (anchor, anchor))
        result = self.db.execute("INSERT INTO identifiers(namespace,normalized_value,display_value,anchor_id) "
                                 "VALUES(?,?,?,?)", (namespace, value, pair[1], anchor))
        return result.lastrowid, anchor

    def resolve(self, pair):
        row = self.db.execute("""SELECT root_id FROM identifiers JOIN canonical_memberships USING(anchor_id)
                                 WHERE namespace=? AND normalized_value=?""", _identifier(pair)).fetchone()
        if not row:
            raise KeyError(pair)
        return row[0]

    def record(self, source, document, revision, modified, targets, facts, *, issuer=None, origin=None):
        """One complete document revision. Returns stable field-to-observation references."""
        targets = tuple(targets)
        with self._transaction():
            result, created = self._record(source, document, revision, modified, targets, facts,
                                           issuer=issuer, origin=origin)
            if created:
                self._refresh("system", "revision")
            return result

    def _record(self, source, document, revision, modified, targets, facts, *, issuer=None, origin=None, run=None):
        """Write inside the caller's transaction. Caller refreshes before committing."""
        for value in (source, document, revision):
            _text(value)
        targets = tuple(targets)
        if origin is not None:
            url = urlsplit(_text(origin))
            if url.scheme != "https" or not url.hostname or url.username is not None or url.query or url.fragment:
                raise ValueError("Use a public HTTPS origin without credentials or query parameters")
        if source == "legacy_unknown" or not targets or not facts:
            raise ValueError("A named source, targets and facts are required")
        issuer = source if issuer is None else _text(issuer)
        if issuer == "legacy_unknown":
            raise ValueError("Reserved historical issuer")
        stamp = datetime.fromisoformat(modified)
        if stamp.tzinfo is None:
            raise ValueError("Upstream time requires a timezone")
        stamp = stamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
        keys = [_identifier(target) for target in targets]
        if len(set(keys)) != len(keys):
            raise ValueError("Duplicate target")
        payload = json.dumps([issuer, origin, stamp, keys, facts], sort_keys=True, allow_nan=False)
        sha = hashlib.sha256(payload.encode()).hexdigest()
        sql = self.db.execute
        if run is None:
            sql("INSERT INTO sources VALUES(?,?,1) ON CONFLICT DO NOTHING", (source, source))
            if sql("SELECT 1 FROM sources WHERE source_id=? AND provider=?",
                   (source, FIXTURE_PROVIDER)).fetchone():
                raise ValueError("Reserved fixture descriptor")
        sql("INSERT INTO source_records(source_id,external_id) VALUES(?,?) ON CONFLICT DO NOTHING",
            (source, document))
        record = sql("SELECT record_id FROM source_records WHERE source_id=? AND external_id=?",
                     (source, document)).fetchone()[0]
        seen = sql("SELECT revision_id,normalized_sha256 FROM source_revisions "
                   "WHERE record_id=? AND upstream_revision=?", (record, revision)).fetchone()
        if seen:
            if seen[1] != sha:
                raise ValueError("Divergent content for an existing revision")
            return dict(sql("SELECT fact_key,observation_id FROM observations WHERE revision_id=?", (seen[0],))), False
        now = _now()
        if run is None:
            run = sql("""INSERT INTO sync_runs(source_id,scope,status,started_at,finished_at)
                     VALUES(?,'local','succeeded',?,?)""", (source, now, now)).lastrowid
        rev = sql("""INSERT INTO source_revisions(record_id,source_id,run_id,upstream_revision,
                     normalized_sha256,origin_url,upstream_modified_at,observed_at,ingested_at)
                     VALUES(?,?,?,?,?,?,?,?,?)""", (record, source, run, revision, sha, origin, stamp, now, now)).lastrowid
        ids = [self._anchor(t, now) for t in targets]
        result = {}
        for key, value in facts.items():
            kind = "text" if key in {"title", "description"} else key
            oid = sql("INSERT INTO observations(revision_id,fact_key,kind,issuer) VALUES(?,?,?,?)",
                      (rev, key, kind, issuer)).lastrowid
            self._fact(oid, key, value, ids, document, revision)
            for _, anchor in ids:
                sql("INSERT INTO observation_targets VALUES(?,?)", (oid, anchor))
            sql("INSERT INTO observation_events(observation_id,evidence_revision_id,state,effective_at) "
                "VALUES(?,?,'active',?)", (oid, rev, now))
            result[key] = oid
        head = sql("""SELECT revision_id FROM source_revisions WHERE record_id=?
                      ORDER BY upstream_modified_at DESC,upstream_revision,normalized_sha256 LIMIT 1""",
                   (record,)).fetchone()[0]
        sql("INSERT INTO record_heads VALUES(?,?) ON CONFLICT(record_id) "
            "DO UPDATE SET revision_id=excluded.revision_id", (record, head))
        return result, True

    def _fact(self, oid, key, value, ids, document, revision):
        sql = self.db.execute
        if key in {"title", "description"}:
            sql("INSERT INTO text_facts VALUES(?,?,'und',?)", (oid, key, _text(value)))
        elif key == "cvss":
            version, score, vector = value
            if type(score) not in (int, float):
                raise ValueError("A numeric score is required")
            sql("INSERT INTO cvss_metrics VALUES(?,?,?,NULL,?)", (oid, version, score, vector))
        elif key == "epss":
            day, score, percentile, model = value
            if type(score) not in (int, float) or (percentile is not None and type(percentile) not in (int, float)):
                raise ValueError("Numeric probability and percentile required")
            sql("INSERT INTO epss_history VALUES(?,?,?,?,?)",
                (oid, date.fromisoformat(day).isoformat(), score, percentile, model))
        elif key == "cwe":
            sql("INSERT INTO weaknesses VALUES(?,?)", (oid, _text(value)))
        elif key == "kev":
            day, status = value
            sql("INSERT INTO kev_entries VALUES(?,?,?,NULL)", (oid, date.fromisoformat(day).isoformat(), status))
        elif key == "advisory":
            sql("INSERT INTO advisories VALUES(?,?,?,?)", (oid, document, _text(value), revision))
        elif key == "alias" and len(ids) == 2:
            sql("INSERT INTO alias_claims VALUES(?,?,?,?)", (oid, ids[0][0], ids[1][0], value))
        else:
            raise ValueError("Unsupported fact or invalid target count")

    def _event(self, kind, actor, reason, claims=(), reverses=None):
        op = self.db.execute("""INSERT INTO identity_operations(kind,actor,rationale,created_at,reverses_id)
                                VALUES(?,?,?,?,?)""",
                             (kind, _text(actor), _text(reason), _now(), reverses)).lastrowid
        for claim in claims:
            self.db.execute("INSERT INTO identity_evidence VALUES(?,?)", (op, claim))
        return op

    def _claims(self):
        return {oid: (left, right, relation) for oid, left, right, relation in self.db.execute("""
            SELECT a.observation_id,l.anchor_id,r.anchor_id,a.relation FROM alias_claims a
            JOIN identifiers l ON l.identifier_id=a.left_id JOIN identifiers r ON r.identifier_id=a.right_id
            JOIN observations o USING(observation_id) JOIN record_heads h ON h.revision_id=o.revision_id
            WHERE NOT EXISTS (SELECT 1 FROM observation_events e WHERE e.observation_id=a.observation_id
                              AND e.state!='active')""")}

    def confirm(self, claim, actor, reason):
        with self._transaction():
            claims = self._claims()
            if claim not in claims or claims[claim][2] != "equivalent":
                raise ValueError("An active equivalence claim is required")
            if claim in self._decisions():
                return "unchanged"
            op = self._event("merge", actor, reason, [claim])
            blocked = self._refresh(actor, reason, op)
            return "conflict" if claim in blocked else "merge"

    def _decisions(self):
        return dict(self.db.execute("""SELECT e.claim_id,o.operation_id FROM identity_operations o
            JOIN identity_evidence e USING(operation_id) WHERE o.kind='merge'
            AND NOT EXISTS (SELECT 1 FROM identity_operations x WHERE x.reverses_id=o.operation_id)
            ORDER BY o.operation_id"""))

    def withdraw(self, oid, actor, reason):
        with self._transaction():
            revision = self.db.execute("SELECT revision_id,issuer FROM observations WHERE observation_id=?", (oid,)).fetchone()
            if not revision:
                raise KeyError(oid)
            if revision[1] == "legacy_unknown":
                raise ValueError("Historical aggregate is immutable")
            if self.db.execute("SELECT 1 FROM observation_events WHERE observation_id=? AND state='withdrawn'",
                               (oid,)).fetchone():
                return
            claims = [oid] if oid in self._claims() else []
            event = self.db.execute(
                "INSERT INTO observation_events(observation_id,evidence_revision_id,state,effective_at) "
                "VALUES(?,?,'withdrawn',?)", (oid, revision[0], _now())
            ).lastrowid
            # The existing identity_evidence FK only accepts alias claims. Bind
            # every decision to the exact event without inventing a claim.
            rationale = json.dumps({"reason": _text(reason), "observation_id": oid, "event_id": event})
            op = self._event("retract", actor, rationale, claims, self._decisions().get(oid))
            self._refresh(actor, reason, op)

    def rebuild(self):
        with self._transaction():
            self._refresh("system", "rebuild")

    def _refresh(self, actor, reason, operation=None):
        # Replay explicit decisions only. A contested decision is suspended until
        # reviewed again, even if the contradicting source disappears later.
        claims = self._claims()
        original = dict(self.db.execute("SELECT anchor_id,root_id FROM canonical_memberships"))
        roots = {anchor: anchor for anchor in original}
        blocked = set()
        for oid, previous in self._decisions().items():
            if oid not in claims:
                event = self.db.execute("""INSERT INTO observation_events
                    (observation_id,evidence_revision_id,state,effective_at)
                    SELECT o.observation_id,h.revision_id,'superseded',? FROM observations o
                    JOIN source_revisions r USING(revision_id) JOIN record_heads h USING(record_id)
                    WHERE o.observation_id=?""", (_now(), oid)).lastrowid
                rationale = json.dumps({"reason": reason, "observation_id": oid, "event_id": event})
                operation = self._event("retract", actor, rationale, [oid], previous)
                continue
            left, right, _ = claims[oid]
            pair = {roots[left], roots[right]}
            against = [other for other, (x, y, rel) in claims.items()
                       if rel == "distinct" and {roots[x], roots[y]} == pair]
            if against:
                operation = self._event("conflict", actor, reason, [oid, *against], previous)
                blocked.add(oid)
                continue
            for key, old in roots.items():
                if old in pair:
                    roots[key] = min(pair)
        for anchor, root in roots.items():
            if original[anchor] != root:
                if operation is None:
                    operation = self._event("split", actor, reason)
                self.db.execute("INSERT INTO identity_moves VALUES(?,?,?,?)",
                                (operation, anchor, original[anchor], root))
                self.db.execute("UPDATE canonical_memberships SET root_id=? WHERE anchor_id=?", (root, anchor))
        self._project()
        return blocked

    def _project(self):
        rows = self.db.execute("""SELECT m.root_id,o.fact_key,o.observation_id,o.issuer,c.version,
            r.source_id,d.external_id,r.upstream_revision FROM observations o
            JOIN observation_targets t USING(observation_id) JOIN canonical_memberships m USING(anchor_id)
            JOIN source_revisions r USING(revision_id) JOIN source_records d USING(record_id)
            JOIN record_heads h ON h.revision_id=r.revision_id
            LEFT JOIN cvss_metrics c USING(observation_id)
            WHERE o.kind!='alias' AND o.fact_key!='legacy_row' AND NOT EXISTS (
              SELECT 1 FROM observation_events e WHERE e.observation_id=o.observation_id AND e.state!='active')""")
        winners = {}
        for root, field, oid, issuer, version, source, doc, revision in rows:
            rank = self.order.get(issuer, len(self.order)) if field == "cvss" else 0
            priority = rank, -float(version or 0), source, doc, revision
            winners[(root, field)] = min(winners.get((root, field), (priority, oid)), (priority, oid))
        self.db.execute("DELETE FROM canonical_projections WHERE policy_version=?", (self.policy,))
        self.db.executemany("INSERT INTO canonical_projections VALUES(?,?,?,?)",
                            [(root, self.policy, field, oid) for (root, field), (_, oid) in winners.items()])

    def projections(self):
        return [tuple(row) for row in self.db.execute("SELECT root_id,field_key,observation_id "
                         "FROM canonical_projections WHERE policy_version=? ORDER BY 1,2", (self.policy,))]
