"""Generates dashboards/starmail-overview.json: python build_dashboard.py [output]."""
import json
import os
import sys
DS = {"type": "prometheus", "uid": "prometheus"}
panels = []
pid = [0]
def nid():
    pid[0] += 1
    return pid[0]
def row(title, y):
    panels.append({"type": "row", "title": title, "id": nid(), "collapsed": False,
                   "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}, "panels": []})
def target(expr, legend="", ref="A", instant=False, fmt="time_series"):
    t = {"datasource": DS, "expr": expr, "refId": ref, "legendFormat": legend}
    if instant:
        t.update({"instant": True, "range": False, "format": fmt})
    else:
        t.update({"range": True})
    return t
def stat(title, expr, x, y, w=6, unit="short", thresholds=None, desc=""):
    steps = thresholds or [{"color": "green", "value": None}]
    panels.append({"type": "stat", "title": title, "id": nid(), "description": desc, "datasource": DS,
        "gridPos": {"h": 4, "w": w, "x": x, "y": y},
        "targets": [target(expr, instant=True)],
        "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": steps}}, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                    "colorMode": "value", "graphMode": "none", "textMode": "auto", "justifyMode": "auto", "orientation": "auto"}})
def ts(title, targets, x, y, w=12, h=8, unit="short", desc="", stack=False):
    panels.append({"type": "timeseries", "title": title, "id": nid(), "description": desc, "datasource": DS,
        "gridPos": {"h": h, "w": w, "x": x, "y": y}, "targets": targets,
        "fieldConfig": {"defaults": {"unit": unit, "custom": {"lineWidth": 1, "fillOpacity": 10,
            "stacking": {"mode": "normal" if stack else "none", "group": "A"}, "showPoints": "never"}}, "overrides": []},
        "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                    "tooltip": {"mode": "multi", "sort": "desc"}}})
T = 'tenant=~"$tenant"'
y = 0
row("Platform", y); y += 1
stat("Active tenants", 'starmail_tenants{status="active"}', 0, y)
stat("Firing alerts", 'sum(starmail_alerts_firing) or vector(0)', 6, y,
     thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 5}])
stat("Job queue lag", 'starmail_jobs_oldest_pending_age_seconds', 12, y, unit="s",
     thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 600}, {"color": "red", "value": 3600}],
     desc="Age of the oldest due job not yet started.")
stat("Webhook deliveries pending", 'starmail_webhook_deliveries_pending', 18, y,
     thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 100}])
y += 4
ts("API requests by status", [target('sum by (status) (rate(starmail_http_requests_total{route!="/metrics"}[$__rate_interval]))', "{{status}}")],
   0, y, unit="reqps", stack=True)
ts("API latency p95 by route", [target('histogram_quantile(0.95, sum by (le, route) (rate(starmail_http_request_duration_seconds_bucket{route!="/metrics"}[$__rate_interval])))', "{{route}}")],
   12, y, unit="s")
y += 8
ts("Job executions by outcome", [target('sum by (outcome) (rate(starmail_worker_jobs_total[$__rate_interval]))', "{{outcome}}")],
   0, y, w=8, unit="ops", stack=True)
ts("Job duration p95 by kind", [target('histogram_quantile(0.95, sum by (le, kind) (rate(starmail_worker_job_duration_seconds_bucket[$__rate_interval])))', "{{kind}}")],
   8, y, w=8, unit="s")
ts("Jobs waiting or running", [target('sum by (kind, status) (starmail_jobs)', "{{kind}} ({{status}})")],
   16, y, w=8, stack=True)
y += 8
row("Service level objectives (30 days, SLO.md)", y); y += 1
budget = [{"color": "red", "value": None}, {"color": "orange", "value": 0.25}, {"color": "green", "value": 0.5}]
for i, (slo, title) in enumerate([("api-availability", "API availability"), ("api-latency", "API latency"),
                                  ("mail-login", "Mail client logins"), ("mail-inbound", "Inbound mail"),
                                  ("provisioning", "Provisioning")]):
    stat(f"{title}: budget left", f'slo:error_budget_remaining:ratio{{slo="{slo}"}}', [0, 5, 10, 15, 20][i], y,
         w=5 if i < 4 else 4, unit="percentunit", thresholds=budget,
         desc=f"Share of the 30-day error budget of {slo} still unspent (below 0: objective missed).")
y += 4
ts("Error ratio by SLO (1 h)", [target('slo:sli_error:ratio_rate1h', "{{slo}}")], 0, y, unit="percentunit",
   desc="Bad events over all events, per SLO. The objective allows 1 - slo:objective:ratio.")
ts("Mail edge outcomes", [
    target('sum by (outcome) (rate(starmail_edge_recipients_total[$__rate_interval]))', "rcpt {{outcome}}", "A"),
    target('sum by (result) (rate(starmail_edge_client_logins_total[$__rate_interval]))', "login {{result}}", "B"),
    target('sum by (outcome) (rate(starmail_edge_messages_total[$__rate_interval]))', "message {{outcome}}", "C")],
   12, y, unit="ops", stack=True)
y += 8
row("Tenants", y); y += 1
panels.append({"type": "table", "title": "Tenant capacity, backups and alerts", "id": nid(), "datasource": DS,
    "gridPos": {"h": 9, "w": 24, "x": 0, "y": y},
    "targets": [
        target(f'max by (tenant) (starmail_tenant_storage_used_bytes{{{T}}})', ref="A", instant=True, fmt="table"),
        target(f'max by (tenant) (starmail_tenant_storage_used_bytes{{{T}}} / starmail_tenant_storage_limit_bytes{{{T}}})', ref="B", instant=True, fmt="table"),
        target(f'max by (tenant) (starmail_tenant_mailboxes{{{T}}})', ref="C", instant=True, fmt="table"),
        target(f'max by (tenant) (starmail_tenant_cell_ready{{{T}}})', ref="D", instant=True, fmt="table"),
        target(f'max by (tenant) (starmail_tenant_last_backup_age_seconds{{{T}}})', ref="E", instant=True, fmt="table"),
        target(f'max by (tenant) (starmail_tenant_legal_holds_active{{{T}}})', ref="F", instant=True, fmt="table"),
        target(f'max by (tenant) (starmail_tenant_alerts_firing{{{T}}})', ref="G", instant=True, fmt="table"),
    ],
    "transformations": [
        {"id": "merge", "options": {}},
        {"id": "organize", "options": {
            "excludeByName": {"Time": True},
            "renameByName": {"tenant": "Tenant", "Value #A": "Storage used", "Value #B": "Of quota",
                "Value #C": "Mailboxes", "Value #D": "Cell ready", "Value #E": "Last backup",
                "Value #F": "Legal holds", "Value #G": "Alerts"}}}],
    "fieldConfig": {"defaults": {"custom": {"align": "auto"}}, "overrides": [
        {"matcher": {"id": "byName", "options": "Storage used"}, "properties": [{"id": "unit", "value": "bytes"}]},
        {"matcher": {"id": "byName", "options": "Of quota"}, "properties": [
            {"id": "unit", "value": "percentunit"}, {"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic"}},
            {"id": "min", "value": 0}, {"id": "max", "value": 1},
            {"id": "thresholds", "value": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "orange", "value": 0.8}, {"color": "red", "value": 1}]}}]},
        {"matcher": {"id": "byName", "options": "Cell ready"}, "properties": [
            {"id": "mappings", "value": [{"type": "value", "options": {"0": {"text": "no", "color": "red"}, "1": {"text": "yes", "color": "green"}}}]},
            {"id": "custom.cellOptions", "value": {"type": "color-text"}}]},
        {"matcher": {"id": "byName", "options": "Last backup"}, "properties": [{"id": "unit", "value": "s"}]},
    ]},
    "options": {"showHeader": True, "sortBy": [{"displayName": "Tenant", "desc": False}]}})
y += 9
ts("Storage used", [target(f'starmail_tenant_storage_used_bytes{{{T}}}', "{{tenant}}")], 0, y, unit="bytes")
ts("Mailboxes", [target(f'starmail_tenant_mailboxes{{{T}}}', "{{tenant}}")], 12, y)
y += 8
row("Cells (Stalwart metrics through the worker)", y); y += 1
ts("Cell scrape up", [target(f'up{{job="starmail-cells", {T}}}', "{{tenant}}")], 0, y, w=8, desc="1 when the worker could fetch the cell's metrics.")
ts("Cell memory", [target(f'stalwart_server_memory_bytes{{job="starmail-cells", {T}}}', "{{tenant}}")], 8, y, w=8, unit="bytes")
ts("Sign-ins", [
    target(f'sum by (tenant) (rate(stalwart_auth_success_total{{job="starmail-cells", {T}}}[$__rate_interval]))', "{{tenant}} ok", "A"),
    target(f'sum by (tenant) (rate(stalwart_auth_failed_total{{job="starmail-cells", {T}}}[$__rate_interval]))', "{{tenant}} failed", "B")],
   16, y, w=8, unit="ops")
y += 8
ts("Open connections by protocol", [
    target(f'sum by (tenant) (stalwart_imap_active_connections{{job="starmail-cells", {T}}})', "{{tenant}} IMAP", "A"),
    target(f'sum by (tenant) (stalwart_smtp_active_connections{{job="starmail-cells", {T}}})', "{{tenant}} SMTP", "B"),
    target(f'sum by (tenant) (stalwart_http_active_connections{{job="starmail-cells", {T}}})', "{{tenant}} HTTP", "C")],
   0, y, w=12)
ts("Cell HTTP requests", [target(f'sum by (tenant) (rate(stalwart_http_request_time_seconds_count{{job="starmail-cells", {T}}}[$__rate_interval]))', "{{tenant}}")],
   12, y, w=12, unit="reqps")
dashboard = {
    "uid": "starmail-overview", "title": "StarMail overview", "tags": ["starmail"],
    "timezone": "browser", "schemaVersion": 41, "version": 1, "editable": False, "graphTooltip": 1,
    "refresh": "30s", "time": {"from": "now-6h", "to": "now"},
    "templating": {"list": [{
        "name": "tenant", "label": "Tenant", "type": "query", "datasource": DS,
        "query": {"query": "label_values(starmail_tenant_info, tenant)", "refId": "tenant"},
        "definition": "label_values(starmail_tenant_info, tenant)",
        "includeAll": True, "multi": True, "allValue": ".*", "refresh": 2, "sort": 1,
        "current": {"selected": True, "text": ["All"], "value": ["$__all"]}}]},
    "annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"},
        "enable": True, "hide": True, "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"}]},
    "panels": panels,
}
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboards", "starmail-overview.json")
json.dump(dashboard, open(out, "w", encoding="utf-8", newline="\n"), indent=2)
open(out, "a", encoding="utf-8", newline="\n").write("\n")
print(len(panels), "panels")
