-- Audit archive (R8), continued: events are shipped as soon as they
-- commit, and the archive is checked against the database on a schedule.

-- Each segment's object version, as the store returned it on upload: a
-- later upload to the same key adds a version on top (Object Lock buckets
-- are versioned) and only this one is locked, so this is the one read back.
-- NULL for segments shipped before this migration and for stores that do
-- not return versions; those are read at their latest version.
ALTER TABLE audit_archive_segments
    ADD COLUMN version_id text CHECK (version_id IS NULL OR length(version_id) BETWEEN 1 AND 1024),
    -- The last check of the segment against the bucket and the database.
    ADD COLUMN verified_at timestamptz,
    -- What that check found wrong; NULL when it passed.
    ADD COLUMN verify_error text;

CREATE INDEX audit_archive_segments_verified_idx
    ON audit_archive_segments (verified_at NULLS FIRST, seq);

-- A notification on commit of every transaction that writes audit events:
-- NOTIFY is delivered only when the transaction commits, and once per
-- transaction. The worker's archiver listens and ships right away.
CREATE FUNCTION audit_events_notify() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('starmail_audit_events', '');
    RETURN NULL;
END;
$$;

CREATE TRIGGER audit_events_notify
    AFTER INSERT ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_notify();
