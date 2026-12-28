-- Platform-wide secrets, sealed with the master key like tenant secrets
-- (bound to the nil tenant and their purpose). `derivation_root` is the key
-- material that webhook secrets, SCIM tokens, fingerprints, the audit-export
-- signing key and cell metrics credentials are derived from. Keeping it
-- sealed here, instead of using the master key directly, lets the master key
-- rotate without changing any of them.
CREATE TABLE platform_secrets (
    purpose text PRIMARY KEY CHECK (purpose IN ('derivation_root')),
    sealed text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    resealed_at timestamptz
);

-- Re-sealing touches one row at a time; these let the sweep skip rows that
-- are already sealed under the current key without reading them all.
CREATE INDEX jobs_sealed_password_idx ON jobs (id)
    WHERE payload ? 'sealedPassword';
