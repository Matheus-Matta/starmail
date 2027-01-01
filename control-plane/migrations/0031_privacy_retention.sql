-- LGPD: records that hold personal data have a retention (src/privacy.rs).
--
-- With STARMAIL_AUDIT_RETENTION_DAYS and the audit archive on, the events
-- of a verified segment may leave the database; the segment then records
-- when. Later checks still compare it with the bucket, its signature and
-- the chain, but no longer with database rows that are gone.
ALTER TABLE audit_archive_segments ADD COLUMN pruned_at timestamptz;

-- Finished notices are pruned by age.
CREATE INDEX notification_emails_finished_idx
    ON notification_emails (updated_at) WHERE status IN ('sent', 'failed');

CREATE INDEX audit_events_created_at_idx ON audit_events (created_at);

-- Audit events stay immutable: no update, ever. A delete is allowed only
-- to the retention sweep, which sets `starmail.audit_retention` for its own
-- transaction (SET LOCAL). The guard keeps application code from erasing
-- history by mistake; it is no defence against the database's owner, who
-- could drop it. The archive (Object Lock) is that defence.
CREATE FUNCTION starmail_audit_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('starmail.audit_retention', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER audit_events_append_only ON audit_events;
CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION starmail_audit_guard();
