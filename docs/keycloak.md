# Keycloak

## Client

In your realm, create a client:

- **Client ID:** `tabs`
- **Standard flow:** on. Other flows: off.
- **Valid redirect URIs:** `https://tabs.example.com/auth/callback`
- **Valid post logout redirect URIs:** `https://tabs.example.com/signed-out` (only for `endSession: true`)
- **PKCE method:** S256
- **Client authentication:** optional. If on, set `oidc.clientSecret` to a [secret reference](../README.md#secrets).

## Groups claim

Open the client, then **Client scopes** → `tabs-dedicated` → **Add mapper** → **By configuration** → **Group Membership**:

- **Token claim name:** `groups`
- **Full group path:** **off**
- **Add to ID token:** on. Tabs reads groups from the ID token only.

With full paths on, Keycloak sends `/platform/sre` instead of `sre` and label access does not match. Tabs does not shorten paths, because `/platform/sre` and `/contractors/sre` would become the same group.

To use realm roles instead, set `oidc.groupsClaim: realm_access.roles` and turn on **Add to ID token** in the `roles` client scope's "realm roles" mapper.

## Tabs

```yaml
oidc:
  issuer: https://keycloak.example.com/realms/corp
  clientID: tabs
adminGroups: [sre]
```

The admin area shows your own groups, which helps to check the mapper. Group changes apply at the next sign-in.
