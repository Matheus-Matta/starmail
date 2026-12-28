-- Online backups: what a backup's archive holds, and so how it is
-- restored. `volume` is the tar of the cell's data volume, copied with the
-- cell stopped; `stalwart` is the tar of a Stalwart store backup taken
-- while the cell served. Set when the file is written; existing files are
-- volume copies.
ALTER TABLE backups
    ADD COLUMN format text CHECK (format IN ('volume', 'stalwart'));

UPDATE backups SET format = 'volume' WHERE storage_key IS NOT NULL;

ALTER TABLE backups
    ADD CONSTRAINT backups_file_has_format CHECK (storage_key IS NULL OR format IS NOT NULL);
