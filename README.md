# Tabs

A vendor-independent app homepage: one page listing every endpoint a user or team can reach. Admins add links by hand or have them discovered from DNS. Users sign in with OIDC and see only the links their groups allow.

**Tabs is a directory, not a security boundary.** Hiding a link does not block access to the app behind it.

## Status of 0.1.0

- **Secrets entered in the UI are stored unencrypted** in `data/secrets.yaml` (file mode `0600`). Anyone who can read the volume or its backups can read them. Use [secret references](#secrets) in production.
- One replica. A restart causes a short outage and signs everyone out.
- OIDC is tested with [Keycloak](docs/keycloak.md).

## Install

Tabs must be served over HTTPS, because its cookies are `Secure`.

### Helm

```sh
helm repo add tabs https://dmakeienko.github.io/tabs/
helm repo update
helm install tabs tabs/tabs -f values.yaml
```

```yaml
# values.yaml
config:
  server:
    externalURL: https://tabs.example.com
  oidc:
    issuer: https://keycloak.example.com/realms/corp
    clientID: tabs
    clientSecret: file:oidc-client-secret   # optional
  adminGroups: [sre]
existingSecret: tabs                        # keys become file:<key>
httpRoute:
  enabled: true
  parentRefs:
    - name: my-gateway
      namespace: gateway-system
      sectionName: https                    # the HTTPS listener
  hostnames: [tabs.example.com]
```

The HTTPRoute needs the [Gateway API](https://gateway-api.sigs.k8s.io) CRDs and an existing Gateway, which terminates TLS. A Gateway in another namespace must allow routes from the release's namespace on that listener (`allowedRoutes`).

### Docker

```sh
docker run -p 8080:8080 \
  -v ./config.yaml:/etc/tabs/config.yaml:ro -v tabs-data:/data \
  dmakeienko12/tabs:0.1
```

Set `server.dataDir: /data` in `config.yaml`.

## Configuration

`config.yaml` (or JSON) belongs to the operator; the app only reads it.

```yaml
version: 1
server:
  listen: :8080                       # default
  externalURL: https://tabs.example.com
  dataDir: data                       # default
  secretsDir: /etc/tabs/secrets       # default, for file:<name>
  sessionTTL: 8h                      # default
oidc:
  issuer: https://keycloak.example.com/realms/corp
  clientID: tabs
  clientSecret: env:TABS_SECRET_OIDC  # optional
  scopes: [openid, profile, email]    # default
  groupsClaim: groups                 # default; paths such as realm_access.roles work
  endSession: false                   # also sign out of the provider
ui:
  defaultGroup: category              # default; or label, or none for one flat list
adminGroups: [sre]

# Optional. These are locked in the UI.
providers:
  - id: corp-ad
    type: activedirectory
    interval: 15m
    address: ldaps://dc1.corp.example.com
    bindDN: CN=svc-tabs,OU=Service,DC=corp,DC=example,DC=com
    password: env:TABS_SECRET_AD
    zones: [corp.example.com]
    caCert: |                         # optional
      -----BEGIN CERTIFICATE-----
rules:
  - provider: corp-ad
    match:                            # all conditions must hold
      - {type: suffix, value: .apps.corp.example.com}
      - {type: prefix, value: test-, not: true}
    labels: [apps, env:prod]
    category: Apps                    # optional; groups the links on the homepage
    scheme: https                     # default; optional port and path
access:
  - label: env:*
    groups: [developers, sre]
  - label: env:prod
    groups: [sre]
```

Changes to `providers`, `rules` and `access` apply within seconds. Other settings need a restart.

### Data files

| File | Written by | Holds |
|---|---|---|
| `settings.yaml` | UI | Providers, rules, label access, category icons and the background added in the UI |
| `secrets.yaml` | UI | Provider secrets entered in the UI |
| `manual.yaml` | UI or operator | Manual links, overrides of discovered links, hidden links |
| `discovery.yml` | Discovery | Discovered links |
| `favorites.yaml` | UI | Each user's favorite links, by the OIDC subject |

Each file starts with `version: 1`. Hand edits are picked up within seconds; UI writes do not keep comments. An invalid file keeps the last good state and shows the error to admins, and Tabs refuses to start with one.

```yaml
# manual.yaml
version: 1
links:
  - name: Grafana
    description: Metrics
    url: https://grafana.example.com
    labels: [infra, env:prod]
    category: Monitoring
```

## Categories and labels

A **category** groups links on the homepage. A link has at most one, so it appears once; links without one are listed under Other. Rules assign it to discovered links, and the link form sets it on manual links or overrides it on discovered ones. If several rules match, the first with a category wins.

Admins add categories on the Categories page, each with an optional icon: an image address, or an uploaded file of up to 64 KB. The rule and link forms offer those categories. One that is in use cannot be deleted, and there is no renaming yet. A category named only in `config.yaml` or `manual.yaml` is listed too, so it can be given an icon.

**Labels** control [access](#access) and are searchable. The homepage can also group by label: a link is then listed under each of its labels, and links without one under Other.

## Favorites

The star on a card adds the link to Favorites, a group that stays on top of the homepage whatever the grouping. A favorite is listed there only, not again in its category or under its labels. Each user has their own, saved on the server, so they follow the user to other browsers.

## Background

Admins set the background of all pages, including the sign-in page, on the Appearance page: plain, dots, grid, a blue, violet or emerald tint, or an uploaded PNG, JPEG, GIF or WebP image of up to 512 KB. The image is shown in full on the sign-in page and faded elsewhere, so that text stays readable. It can be fetched without signing in, so upload nothing internal.

## Icons

A card shows the tool's `/favicon.ico`, or its category icon if there is none. Tabs fetches favicons and category icon addresses itself, waiting at most 2 seconds, and keeps them in memory: for a day, or for an hour if it got no icon. So Tabs needs direct network access to a tool (no HTTP proxy), and must trust its certificate, to show its icon; the same goes for the host of a category icon address. An icon is at most 256 KB, and redirects are followed only to the same address or its HTTPS form. It never fetches from loopback or link-local addresses.

## Access

- Links with no restricted label are visible to every signed-in user.
- **Every** entry matching any label of a link must be satisfied, so adding an entry never widens access. With the example above, an `env:prod` link needs a group from both entries.
- An empty group list means nobody. `*` is allowed only at the end of a label.
- Group names are matched exactly.

## Discovery

Rules match hostnames from A, AAAA and CNAME records, ignoring case; wildcard records are skipped. A matching link goes live without approval, so **the rule is the approval**. Preview it, and give it a restricted label if not everyone should see the links.

A run that would remove more than half of a provider's links pauses until an admin confirms. Changes to a rule's labels and category still reach the links already listed, also when a run pauses or fails.

For Active Directory, Tabs needs LDAPS and a service account that can read the DNS partitions (an ordinary domain user can by default).

## Secrets

A provider password can be a reference: `env:TABS_SECRET_*`, or `file:<name>` inside `secretsDir`. The UI rejects references that `config.yaml` uses. Admins can point a provider they create, at any address, at every other such reference, so only put secrets there that Tabs admins may see.

## Development

```sh
docker compose -f deploy/dev/compose.yaml up -d --wait   # Keycloak and a Samba domain controller
go run ./cmd/tabs -config deploy/dev/config.yaml         # http://localhost:8080
go test ./...
go test -tags integration ./internal/discovery/activedirectory/
```

The Keycloak users are `admin` / `admin` and `dev` / `dev`. To discover from Samba, add a provider with address `ldaps://localhost:1636`, bind DN `CN=svc-tabs,CN=Users,DC=corp,DC=example,DC=com`, password `Passw0rd!`, zone `corp.example.com` and the certificate in `deploy/dev/certs/ca.pem`.

## Releasing

Commits follow [Conventional Commits](https://www.conventionalcommits.org). Merging the release-please pull request tags, releases and publishes, once CI passes on `main`. The repository needs:

- secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`
- "Allow GitHub Actions to create and approve pull requests" enabled
- a `gh-pages` branch served by GitHub Pages, which holds the Helm repository index
- secrets `RELEASE_APP_CLIENT_ID` and `RELEASE_APP_PRIVATE_KEY` of a GitHub App installed on the repository, with read and write access to contents, issues and pull requests. Without them, CI on the release pull request waits for approval.
