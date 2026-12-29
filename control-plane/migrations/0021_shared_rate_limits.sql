-- High availability: request budgets shared by every API replica (R4), and
-- fleet-wide cadence of the worker's periodic tasks.

-- Token buckets of the API rate limiter. Unlogged: a crash empties them,
-- which only hands every client a full allowance again.
CREATE UNLOGGED TABLE rate_limit_buckets (
    scope text NOT NULL,
    key text NOT NULL,
    tokens double precision NOT NULL,
    updated_at timestamptz NOT NULL,
    -- When the bucket is full again: past that, the row is indistinguishable
    -- from a missing one and may be pruned.
    full_at timestamptz NOT NULL,
    PRIMARY KEY (scope, key)
);
CREATE INDEX rate_limit_buckets_full_at_idx ON rate_limit_buckets (full_at);

-- Digests of bearer tokens the authenticator recently accepted: they are
-- exempt from blocks of their address after failed authentications.
CREATE UNLOGGED TABLE rate_limit_known_good (
    token_digest text PRIMARY KEY,
    seen_at timestamptz NOT NULL
);
CREATE INDEX rate_limit_known_good_seen_at_idx ON rate_limit_known_good (seen_at);

-- Takes `cost` requests from each bucket `(scope, key)`, all or none, on the
-- database clock (replicas' clocks do not matter). An entry of cost 0 is a
-- guard: it refuses when its bucket is empty and takes nothing, and is
-- skipped when `token` is known good within `known_good_seconds`.
-- Returns one row: the first refusing scope and how long until it admits
-- one request (both NULL when admitted), and the age in seconds of the
-- token's known-good mark (NULL without one).
CREATE FUNCTION rate_limit_take(
    p_scopes text[],
    p_keys text[],
    p_per_second double precision[],
    p_burst double precision[],
    p_cost double precision[],
    p_token text,
    p_known_good_seconds double precision
) RETURNS TABLE (refused_scope text, wait_seconds double precision, known_good_age double precision)
LANGUAGE plpgsql AS $$
DECLARE
    now_ts timestamptz := clock_timestamp();
    level double precision;
    good_age double precision;
    i integer;
BEGIN
    IF p_token IS NOT NULL THEN
        SELECT extract(epoch FROM now_ts - g.seen_at) INTO good_age
        FROM rate_limit_known_good g WHERE g.token_digest = p_token;
    END IF;
    known_good_age := good_age;

    INSERT INTO rate_limit_buckets (scope, key, tokens, updated_at, full_at)
    SELECT t.s, t.k, t.b, now_ts, now_ts
    FROM unnest(p_scopes, p_keys, p_burst) AS t(s, k, b)
    ORDER BY t.s, t.k
    ON CONFLICT (scope, key) DO NOTHING;
    -- One lock order for every caller: no deadlocks.
    PERFORM 1 FROM rate_limit_buckets b
    WHERE (b.scope, b.key) IN (SELECT t.s, t.k FROM unnest(p_scopes, p_keys) AS t(s, k))
    ORDER BY b.scope, b.key
    FOR UPDATE;

    FOR i IN 1 .. coalesce(array_length(p_scopes, 1), 0) LOOP
        CONTINUE WHEN p_cost[i] = 0
            AND good_age IS NOT NULL AND good_age < p_known_good_seconds;
        SELECT least(p_burst[i],
                     b.tokens + greatest(0, extract(epoch FROM now_ts - b.updated_at)) * p_per_second[i])
        INTO level
        FROM rate_limit_buckets b WHERE b.scope = p_scopes[i] AND b.key = p_keys[i];
        IF level < 1 THEN
            refused_scope := p_scopes[i];
            wait_seconds := (1 - level) / p_per_second[i];
            RETURN NEXT;
            RETURN;
        END IF;
    END LOOP;

    UPDATE rate_limit_buckets b
    SET tokens = r.level - r.c,
        updated_at = now_ts,
        full_at = now_ts + make_interval(secs => (r.bu - (r.level - r.c)) / r.ps)
    FROM (
        SELECT t.s, t.k, t.ps, t.bu, t.c,
               least(t.bu, x.tokens + greatest(0, extract(epoch FROM now_ts - x.updated_at)) * t.ps) AS level
        FROM unnest(p_scopes, p_keys, p_per_second, p_burst, p_cost) AS t(s, k, ps, bu, c)
        JOIN rate_limit_buckets x ON x.scope = t.s AND x.key = t.k
        WHERE t.c > 0
    ) r
    WHERE b.scope = r.s AND b.key = r.k;
    RETURN NEXT;
END
$$;

-- Spends one request of a bucket without refusing (down to empty): a failed
-- authentication.
CREATE FUNCTION rate_limit_spend(
    p_scope text,
    p_key text,
    p_per_second double precision,
    p_burst double precision
) RETURNS void
LANGUAGE sql AS $$
    INSERT INTO rate_limit_buckets AS b (scope, key, tokens, updated_at, full_at)
    VALUES (p_scope, p_key, greatest(0, p_burst - 1), clock_timestamp(),
            clock_timestamp() + make_interval(secs => least(p_burst, 1) / p_per_second))
    ON CONFLICT (scope, key) DO UPDATE SET
        tokens = greatest(0, least(p_burst,
            b.tokens + greatest(0, extract(epoch FROM clock_timestamp() - b.updated_at)) * p_per_second) - 1),
        updated_at = clock_timestamp(),
        full_at = clock_timestamp() + make_interval(secs => (p_burst - greatest(0, least(p_burst,
            b.tokens + greatest(0, extract(epoch FROM clock_timestamp() - b.updated_at)) * p_per_second) - 1))
            / p_per_second);
$$;

-- When each periodic worker task last ran, across all workers. Workers
-- claim a due task under an advisory lock, so each runs once per interval
-- whatever the number of workers.
CREATE TABLE worker_task_runs (
    task text PRIMARY KEY,
    last_run_at timestamptz NOT NULL,
    last_worker text NOT NULL
);
