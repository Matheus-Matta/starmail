# License and clean-room boundary

This is an engineering policy, not legal advice. A lawyer should review the
product and distribution model before a commercial release.

## Allowed sources

- Bulwark code is AGPL-3.0-only and may be modified under that license.
- In Stalwart, only files or snippets marked `AGPL-3.0-only` or another
  compatible open-source license may be used as implementation material.
- Public protocol specifications (JMAP, IMAP, SMTP, CalDAV, CardDAV, WebDAV,
  OAuth/OIDC and SCIM) and public API behaviour may be implemented independently.

## Prohibited sources and actions

- Do not copy, adapt or translate code marked `LicenseRef-SEL`.
- Do not bypass a licence check, forge a licence, patch licence validation or
  enable the upstream `enterprise` Cargo feature.
- Do not use the removed SEL implementation as a line-by-line design guide.
- Do not send AI-generated issues, pull requests or security reports to the
  Stalwart maintainers; their repository explicitly disallows this.

## Mechanical boundary

The StarMail Stalwart branch is created by running the upstream command:

```powershell
python resources\scripts\ossify.py crates
```

For the current v1.3.2 checkout this removes 75 files, empties 2 crate roots,
and removes 2,506 proprietary snippets from 182 mixed files. In addition,
`crates/main/Cargo.toml` excludes `enterprise` from default features.

Every upstream refresh must repeat this process and pass all of the following:

1. No build command enables `enterprise`.
2. A licence scan finds no SEL-only Rust implementation in the build context.
3. Unit, integration, authorization-isolation and data-leakage tests pass.
4. AGPL source-offer and attribution requirements are prepared for deployment
   ("Commercial deployment", below).

## Product architecture boundary

The first StarMail tenant implementation will be an original control plane
that talks to community Stalwart through supported APIs and provisions an
isolated data-plane instance per tenant. This avoids depending on, emulating,
or modifying Stalwart's proprietary multi-tenancy implementation. Bulwark will
consume StarMail's own tenant/admin API for management screens.

Keeping the control plane as a separate service creates a useful technical
boundary, but it does not by itself settle AGPL obligations. Legal review is
still required before deciding which StarMail components can remain private.


## Commercial deployment

This is the engineering checklist for running StarMail as a paid service.
It does not replace the legal review above.

What each part is:

| Part | Licence | What the operator must do |
| --- | --- | --- |
| Stalwart (tenant cells), `stalwart/` | AGPL-3.0-only, modified (the SEL code removed, `enterprise` not built) | Offer its corresponding source to every user who reaches a cell over the network. Never ship or enable code under `LicenseRef-SEL`; buy a Stalwart Enterprise licence instead if an enterprise feature is ever needed. |
| Bulwark (webmail and the StarMail administration screens), `bulwark/` | AGPL-3.0-only, modified | Offer its corresponding source the same way, and keep its copyright and licence notices. The administration screens built into it are part of that modified Bulwark and are offered with it. |
| Control plane, edge, relay, cellcrypt, netguard, docker proxy, `control-plane/` | StarMail's own code, AGPL-3.0-only (root `LICENSE`, since 2027-01-01) | Offer its source with the rest. It links no Stalwart or Bulwark code and talks to the cells only over their HTTP, JMAP and mail protocols (licence gate, checks 4 and 5), so its licence is StarMail's choice, not inherited. Its image ships the notices of its dependencies (`THIRD_PARTY_NOTICES.md`). |
| Observability stack | Upstream images, unmodified | Nothing beyond the upstream licences. |

The source offer (AGPL section 13), set up for each deployment:

1. Build the archives of the running versions:
   `scripts/source-bundle.sh <dir>` (Stalwart and Bulwark with StarMail's
   changes, their build files and licences, and `SOURCES.md` with their
   SHA-256). Publish them, free of charge and without registration, for
   as long as those versions run, and again after every upgrade.
2. Set `STARMAIL_SOURCE_URL` to where they are published, on the API and
   on every edge. The API then serves the offer at `GET /source` (public),
   and the edges name it in their SMTP, IMAP, submission and POP3
   greetings, which every mail client user sees.
3. Set Bulwark's `SOURCE_CODE_URL` to the same place: the webmail shows it
   in Settings > About.
4. Link `/source` from the service's terms and its web pages.

Where the code lives: StarMail is a public community project, and this
monorepo (https://github.com/Matheus-Matta/starmail) holds the control
plane, `stalwart/` and `bulwark/` with StarMail's changes. The Compose files
therefore default `STARMAIL_SOURCE_URL` to it. A deployment running an
unmodified release can point both URLs at that release's tag, for example
`https://github.com/Matheus-Matta/starmail/tree/<tag>` (and
`.../tree/<tag>/bulwark` for Bulwark's `SOURCE_CODE_URL`). A deployment
that changes any of the code must publish its own changed copy and point
the URLs there. The archives of step 1 remain the way to publish the exact
running versions.

Dependencies: `scripts/license-gate.sh` fails when a control-plane
dependency is under a copyleft or unknown licence, or when its notices are
stale (regenerate them with `scripts/dependency-licences.py --notices
control-plane/THIRD_PARTY_NOTICES.md`). Bulwark's own npm dependencies are
part of an AGPL program and need only be compatible with it.

Names: "Stalwart" and "Bulwark" are their authors' names; StarMail is sold
under its own name and does not present itself as either product. Its
screens and user documentation say "StarMail" (the webmail is "StarMail
Webmail", the cells' server "the mail server"). Credit and licences stay
where the AGPL puts them: each project's copyright and licence files, the
modified files' notices, `THIRD_PARTY_NOTICES.md`, the source offer, and
Settings > About.

## Third-party services

The optional observability stack (`observability/`, Compose profiles
`observability` and `otel`) runs unmodified upstream images as separate
services: Prometheus, Alertmanager and the OpenTelemetry Collector
(Apache-2.0) and Grafana OSS (AGPL-3.0). StarMail ships only their
configuration, alert rules and a generated dashboard. Tenant cells expose
Stalwart's own Prometheus exporter, which is marked
`AGPL-3.0-only OR LicenseRef-SEL` and is used under the AGPL by configuration
through the registry API, as other cell settings are; none of its code is
copied into StarMail.

## Mail migration

The migration worker reads sources with StarMail's own IMAP4rev1 client
(`control-plane/src/imap.rs`, written from RFC 3501) and writes into cells
through standard JMAP (RFC 8620/8621). It signs in through the recovery
administrator with Stalwart's master-user login, an OSS feature configured
through the registry API; no Stalwart code is copied and no enterprise
feature is used.

## Off-site backup storage

Backups can go to any S3-compatible bucket through StarMail's own client
(`control-plane/src/s3.rs`), written from AWS's public Signature Version 4
documentation; no AWS SDK or Stalwart code is used. The S3 service is the
operator's choice and is not shipped with StarMail (development tests used
an unmodified SeaweedFS image, Apache-2.0).

## Online backups

Online backups use Stalwart's own store backup and `--restore-backup`
command. That code (`crates/store/src/backup`, the RocksDB backend's backup
and the maintenance task) is marked `AGPL-3.0-only OR LicenseRef-SEL` and
is part of the OSS build without the `enterprise` feature. StarMail uses
it under the AGPL as a running service: through the registry API (setting
`DataRetention.backupTarget`, creating a `StoreMaintenance` task) and the
binary's command line. No Stalwart code is copied into the control plane.


## Inbound mail edge and DKIM

The mail edge (`control-plane/src/edge/mod.rs`) is original StarMail code,
written from RFC 5321 (SMTP), RFC 3207 (STARTTLS) and the public PROXY
protocol v2 specification; it shares no code with Stalwart's SMTP server.
DKIM keys, their signing and the zone the cell suggests for a domain
(`dnsZoneFile`) come from Stalwart's OSS build (`AGPL-3.0-only OR
LicenseRef-SEL` files, without the `enterprise` feature). StarMail reads
them through the registry API and sets the SMTP listener's
`overrideProxyTrustedNetworks`, using that code under the AGPL as a running
service. Nothing is copied.

## Mail clients through the edge

The client side of the edge (`control-plane/src/edge/client.rs`) is original
StarMail code, written from RFC 9051 and RFC 3501 (IMAP), RFC 4954 (SMTP
AUTH), RFC 1939 and RFC 5034 (POP3), RFC 4616 (PLAIN), RFC 7628
(OAUTHBEARER), RFC 8314 (implicit TLS) and RFC 6186 (SRV). It shares no code
with Stalwart's servers. The cells check the credentials with Stalwart's OSS
IMAP, submission and POP3 listeners, configured through the registry API
(`overrideProxyTrustedNetworks`), without the `enterprise` feature.

