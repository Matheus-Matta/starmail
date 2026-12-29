-- What each cell host reports about its tenant network guard
-- (`starmail-netguard`), with every worker check-in.
--
-- guard_applied_at: when the guard last applied its ruleset successfully,
--   in the database's clock (the worker sends the age). NULL: no guard
--   status on that host, so its cells are unguarded.
-- guard_resolvers:  the resolvers the guard lets DNS reach; empty, DNS is
--   not restricted.
-- cell_resolvers:   the resolvers the host's worker gives cells
--   (`STARMAIL_TENANT_DNS`); NULL without Docker.
ALTER TABLE cell_hosts
    ADD COLUMN guard_applied_at timestamptz,
    ADD COLUMN guard_resolvers text[],
    ADD COLUMN cell_resolvers text[];
