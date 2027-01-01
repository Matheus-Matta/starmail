# Development tokens

Prometheus and Alertmanager read their bearer tokens from these files. The
values are the development defaults of `compose.control-plane.yml`, and they
are public. In production, write the real `STARMAIL_METRICS_TOKEN` and
`STARMAIL_ALERTMANAGER_TOKEN` to files outside the repository and point
`STARMAIL_METRICS_TOKEN_FILE` and `STARMAIL_ALERTMANAGER_TOKEN_FILE` at them
(see PRODUCTION.md).
