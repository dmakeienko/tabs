# Tabs: a vendor-independent app homepage

## Context

Infrastructure and PaaS teams need one page listing every endpoint a user or team can reach, from infra tools to app environments, without depending on Microsoft My Apps. Admins add links by hand or have them discovered from DNS providers. Users sign in with OIDC and see only the links their groups allow.

Tabs is a public, open-source project that any organization can install. It is designed for about 1,000 links and a few hundred users per installation.

Tabs is a directory, not a security boundary. Hiding a link does not block access to the app behind it.

## Releases

**0.1.0**
- Manual links, label access rules and Active Directory discovery
- OIDC sign-in, tested and documented with Keycloak
- Search, sorting by name, grouping by category or label
- Docker image, Helm chart and full GitHub workflows

**Later**
- Encryption of secrets entered in the UI (next release)
- Cloudflare, Route 53 and OpenStack discovery
- Tested and documented Entra ID support

**Not planned yet:** multiple replicas, team-level admins, a public API, link health checks, an audit page, writing to DNS.

## Architecture

A Go backend with server-rendered templates and htmx, shipped as one binary. One process, one replica, no database. State is YAML files in a data directory. A restart causes a short outage and signs everyone out.

| File | Written by | Holds |
|---|---|---|
| `config.yaml` or `.json` | Operator, read-only to the app | Server, OIDC and admin group settings; optionally providers, rules and label access |
| `data/settings.yaml` | UI | Providers, discovery rules and label access added in the UI |
| `data/secrets.yaml` | UI | Provider secrets entered in the UI, **in plaintext in 0.1.0** |
| `data/manual.yaml` | UI or operator | Manual links, overrides of discovered links, hidden links |
| `data/discovery.yml` | Discovery only | Discovered links |
| `data/favorites.yaml` | UI | Each user's favorite links |

- Every file has a `version: 1` field. Upgrades within a major version keep reading older files. Before 1.0, a minor release may break formats, with migration notes.
- Items from `config.yaml` are locked in the UI. An id defined in both `config.yaml` and `settings.yaml` is a validation error.
- Writes are atomic (temp file, then rename) and serialized by a lock that re-reads the file first, so hand edits are not lost.
- Files are polled for changes. An invalid file keeps the last good state and shows an error to admins.
- UI writes do not preserve YAML comments.

## Links

```yaml
# manual.yaml
version: 1
links:
  - id: 7f3c...               # generated if missing
    name: Grafana
    description: Metrics      # optional
    url: https://grafana.example.com
    labels: [infra, env:prod]
overrides:
  - id: a91e...               # id of the discovered link
    name: Payments            # only the changed fields are stored
    addLabels: [team:payments]
    removeLabels: [apps]
    hidden: false
```

- `name` and `url` must be non-empty; `labels` is a list and may be empty. Only `http` and `https` URLs are accepted.
- Labels are plain (`infra`) or `key:value` (`env:prod`), split at the first colon.
- A discovered id is a hash of the normalized URL. It is stable between runs, and the same URL from two providers becomes one link with combined labels.

**Overrides**
- Overrides apply per field; everything else keeps following discovery.
- Label edits are stored as additions and removals, so a restricted label added to a rule later still reaches the link. The UI warns when an admin removes a restricted label.
- "Reset" deletes the override. Deleting a discovered link sets `hidden: true`, so it does not return on the next run.
- If the discovered link disappears, its override is kept and flagged as orphaned in the admin area, but not shown on the homepage.

**Same URL twice:** a manual link and a discovered link with the same normalized URL become one card. The manual name and description win, and labels from both are combined, so a manual duplicate cannot bypass a restriction.

## Access

```yaml
access:
  - label: env:*
    groups: [developers, sre]
  - label: env:prod
    groups: [sre]
```

- Links with no restricted label are visible to every signed-in user.
- **Every** rule that matches any label on a link must be satisfied. A rule is satisfied when the user has at least one of its groups. An empty group list means nobody.
- Exact and wildcard rules both apply; the more specific one does not win. In the example, an `env:prod` link needs a group from both rules, so `sre` must be listed under `env:*` too. Adding a rule can never widen access.
- `*` is allowed only at the end of a label, as in `env:*` or `team:pay*`. A bare `*` is rejected, because unlabeled links would still be visible.
- Filtering happens on the server, so hidden links and their labels never reach the browser, including through search or group headings.
- There is one global admin role. Admins see everything in the admin area; their homepage follows the same rules as everyone else's.

## Authentication

- Authorization code flow with S256 PKCE, `state` and `nonce`, using `coreos/go-oidc` and `x/oauth2`. The client secret is optional.
- The groups claim name is configurable, including nested paths such as `realm_access.roles`. Admins are defined by `adminGroups`. A missing claim counts as no groups.
- Group names are simple (`devops`, `sre`, `infrastructure`) and matched exactly. The Keycloak docs show turning off "Full group path" in the group mapper. The app never shortens paths, because `/platform/sre` and `/contractors/sre` would become the same group; it warns admins if it receives names starting with `/`.
- The admin area shows the signed-in admin's own groups to help with setup.
- Sessions live in server memory with a random id in a `Secure`, `HttpOnly`, `SameSite=Lax` cookie.
- Sessions last 8 hours by default. Group changes, including removal of an admin, apply at the next sign-in.
- Signing out ends only the Tabs session. Ending the provider session as well is a config option.
- There is no local emergency account. During a Keycloak outage nobody new can sign in, but operators can still edit the YAML files.
- Strict CSP, no inline scripts, vendored htmx with eval disabled, and the standard library's `http.CrossOriginProtection` against CSRF.

## Discovery

```yaml
providers:
  - id: corp-ad
    type: activedirectory
    interval: 15m
    address: ldaps://dc1.corp.example.com
    bindDN: CN=svc-tabs,OU=Service,DC=corp,DC=example,DC=com
    password: env:TABS_SECRET_AD    # or file:<name>, or entered in the UI
    caCert: |                       # optional
      -----BEGIN CERTIFICATE-----
    zones: [corp.example.com]
rules:
  - provider: corp-ad
    match:                          # all conditions must hold
      - {type: suffix, value: .apps.corp.example.com}
      - {type: prefix, value: test-, not: true}
    labels: [apps, env:prod]
    scheme: https                   # default; optional port and path
```

**Rules**
- DNS returns hostnames, not URLs, so rules match the hostname, case-insensitively, and the rule builds the URL. The default link name is the hostname.
- Conditions are `contains`, `prefix` and `suffix`. Each can be negated, and a rule needs at least one.
- A, AAAA and CNAME records are used; wildcard records are skipped. Records matching no rule are ignored.
- If several rules match, labels are combined and the first rule sets scheme, port and path.
- Matching links go live without approval, so the rule is the approval. The form previews matching hostnames and warns when a rule assigns no restricted label.
- The app does not check that a web server answers.

**Runs**
- Each provider runs on its interval or from its own "Rediscover now" button, which reports what was added, changed and removed. There is no exposed API for this.
- Links whose records are gone are removed after a successful run. If a run, scheduled or forced, would remove more than half of a provider's links, it pauses until an admin confirms. Rule labels and categories still update on the listed links after a paused or failed run.
- A failed run keeps the previous links and shows the error.

**Active Directory (0.1.0)**
- `go-ldap` over LDAPS only, with a service account and password. No Kerberos and no unencrypted LDAP.
- A custom CA certificate can be pasted in the UI.
- Paged search of the domain, forest and legacy DNS partitions, with a decoder for the binary `dnsRecord` attribute. Tombstoned records are skipped.

**Later providers**

| Provider | Approach |
|---|---|
| Cloudflare | API token with zone and DNS read |
| Route 53 | `aws-sdk-go-v2`, default credential chain so IRSA works, alias records included |
| OpenStack | Designate through `gophercloud`, application credentials |

## Provider secrets

- Admins can configure a provider completely from the UI, including its secret.
- Secrets are write-only in the UI: they can be replaced but never viewed. They are never logged.
- Changing a provider's address or CA certificate requires entering the secret again, so it cannot be redirected to another server.
- Alternatively, a secret can be a reference: `env:TABS_SECRET_*`, or `file:<name>` inside a configured secrets directory. Other locations are rejected. Providers in `config.yaml` must use references.

> **Known limitation in 0.1.0:** secrets entered in the UI are stored unencrypted in `data/secrets.yaml`, with file mode `0600`. Anyone who can read the volume or its backups can read them. The UI and docs say so and recommend references for production.

## UI

- **Home:** small clickable cards with name, description, host and labels.
  - Grouped by category, links sorted by name; the order can be reversed. Each link appears once. Links without a category go under "Other".
  - A menu switches to grouping by label, where a link appears under each of its labels and links without one go under "Other".
  - The same menu switches to one flat list. The choice is remembered in the browser. Admins can set it as the default in `config.yaml`.
  - Categories are added on their own admin page, each with an optional icon set by address or upload.
  - A search box filters by name, host, category and label.
- **Admin:** Links (with a manual, discovered, overridden or orphaned badge), Providers, Rules, Categories, Access.
- Light and dark themes, keyboard accessible, usable on mobile.

Every admin change is written to the application log with who, what and when.

## Code layout

```
cmd/tabs/main.go
internal/config/      load, validate, secret references
internal/store/       YAML files, atomic writes, reload, merge
internal/access/      visibility rules
internal/auth/        OIDC, sessions, middleware
internal/discovery/   scheduler, rule matching, Provider interface
internal/discovery/activedirectory/
internal/web/         handlers, templates/, static/ (go:embed)
charts/tabs/
deploy/dev/           compose file with Keycloak, Samba AD and sample config
.github/workflows/    ci.yml, release.yml
```

Providers implement one interface: `Records(ctx) ([]Record, error)`. Logs use `slog`; `/healthz` and `/readyz` serve probes.

## Packaging and CI/CD

| Artifact | Location |
|---|---|
| Image | Docker Hub, `dmakeienko12/tabs` |
| Helm chart | GitHub releases, indexed on GitHub Pages at `https://dmakeienko.github.io/tabs/` |

**Image:** multi-stage build to distroless static, non-root, read-only root filesystem, amd64 and arm64.

**Chart:** one-replica Deployment with `Recreate` strategy, PVC for `data/`, ConfigMap for `config.yaml`, existing Secret references, optional Gateway API HTTPRoute and service account annotations.

**`ci.yml`** on pull requests and main:
- `golangci-lint` (with gosec), `go test -race`, `actionlint`, `hadolint`, `helm lint` and template validation
- `govulncheck`, CodeQL, Trivy on the image and chart, gitleaks

**`release.yml`** on main:
- release-please reads Conventional Commits and maintains a release PR. Merging it creates the semver tag and GitHub release and updates the chart's `version` and `appVersion`.
- Publishing runs in the same workflow, because tags made with `GITHUB_TOKEN` do not trigger other workflows.
- The image is pushed as `X.Y.Z`, `X.Y`, `X` and `latest` with SBOM and provenance, then signed with cosign. The `X` tag starts at 1.0.
- The chart is released with the built-in `GITHUB_TOKEN`.
- release-please uses a GitHub App token, so CI runs on the release PR without approval.

Actions are pinned by commit SHA, and Dependabot covers Go, Actions and Docker.

**Needed from the maintainer before 0.1.0**
- Repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`
- "Allow GitHub Actions to create and approve pull requests" enabled in repository settings
- A `gh-pages` branch served by GitHub Pages
- A GitHub App for release-please and its two secrets
- A check of a pre-release build against a real Active Directory domain

## Build order

Work happens on a feature branch, with tests in each step.

1. Config, store, merge and access rules
2. OIDC, sessions and the Keycloak dev setup
3. Homepage (cards, grouping, search) and admin management of links and label access
4. Discovery engine, provider and rule UI, secrets
5. Active Directory provider with the Samba test setup
6. Dockerfile and Helm chart
7. Workflows and README

## Verification

- **Unit tests**
  - Merging: per-field overrides, label additions and removals, same-URL links, orphaned and hidden links
  - Access: none, one and several restricted labels, wildcards, overlapping rules, empty groups
  - Rules: combined and negated conditions, URL building
  - Storage: atomic writes, invalid files, file versions, URL scheme rejection
- **Discovery tests:** the removal safeguard on scheduled and forced runs, and failed runs keeping previous links.
- **Secret tests:** secrets never appear in pages or logs, address or CA changes require re-entry, reference limits hold.
- **Auth tests:** an in-process fake OIDC issuer checks the S256 challenge and rejects a wrong state, nonce or verifier. Non-admins get 403 on every admin route.
- **Active Directory tests:** byte fixtures for the `dnsRecord` decoder, and an integration test against a Samba domain controller in a container.
- **End to end in a browser:** sign in as an admin and as a normal user, add a link, restrict its label, and confirm the normal user cannot see it or find it by search. Then override, hide and reset a discovered link.
- **Kubernetes:** install the chart on `kind`, add a link, restart the pod and confirm it persists.
- **Pipelines:** `actionlint` locally, then a real pull request run.

**Release gate:** Samba does not prove that discovery works against Windows Server. 0.1.0 is tagged only after the real AD check. If that check cannot happen, AD support is labeled beta.
