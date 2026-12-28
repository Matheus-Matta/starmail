-- Off-site backup storage: where each backup's file lives, `local` (the
-- worker's backup directory) or `s3` (the configured bucket). Set when the
-- file is written; existing files are on the local backup volume.
ALTER TABLE backups
    ADD COLUMN location text CHECK (location IN ('local', 's3'));

UPDATE backups SET location = 'local' WHERE storage_key IS NOT NULL;

ALTER TABLE backups
    ADD CONSTRAINT backups_file_has_location CHECK (storage_key IS NULL OR location IS NOT NULL);
