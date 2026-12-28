-- Audit archive (R8): the worker ships the audit log, in signed and chained
-- segments, to a bucket with S3 Object Lock, out of reach of a database
-- superuser.
--
-- Events are taken in the order of the transaction that wrote them: every
-- event whose transaction id is below the oldest transaction still running
-- is final (committed or gone), so a segment never skips an event that
-- commits late. Existing events all carry this migration's transaction id
-- and go into the first segment.
ALTER TABLE audit_events
    ADD COLUMN txid xid8 NOT NULL DEFAULT pg_current_xact_id();

CREATE INDEX audit_events_txid_idx ON audit_events (txid, id);

CREATE TABLE audit_archive_segments (
    seq bigint PRIMARY KEY CHECK (seq > 0),
    object_key text NOT NULL UNIQUE,
    -- SHA-256 of the whole object: the next segment's `previous`.
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    event_count integer NOT NULL CHECK (event_count > 0),
    -- The cursor: the last event shipped, in (txid, id) order.
    last_txid xid8 NOT NULL,
    last_event_id uuid NOT NULL,
    first_event_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    key_id text NOT NULL,
    lock_mode text NOT NULL CHECK (lock_mode IN ('COMPLIANCE', 'GOVERNANCE')),
    retain_until timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
