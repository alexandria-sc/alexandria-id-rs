# alexandria-id

Sign-in through [Alexandria ID](https://id.alexandria.sc) for Alexandria's Rust products
(Hermes, Plutus, Pharos). Alexandria ID is Keycloak; this crate is the OpenID Connect
client every product would otherwise write for itself:

- the issuer comes from configuration, everything else from its discovery document;
- authorization code flow with PKCE and a nonce;
- discovery document and signing keys cached for an hour, and fetched again at once when a
  token is signed with a key the cache does not hold (Keycloak key rotation);
- ID token verification through the [`openidconnect`](https://crates.io/crates/openidconnect)
  crate: signature, issuer, audience, expiry, nonce and access token hash;
- the claims Alexandria ID adds: the product's client `roles`, the company slug `org`, and
  `impersonator` while staff are viewing as someone;
- RP-initiated logout, so signing out of a product ends the Alexandria ID session too.

It does not touch HTTP routing, cookies or sessions: each product keeps the PKCE verifier and
nonce under the state until the callback, and runs its own session.

## Use

```toml
[dependencies]
alexandria-id = { git = "https://github.com/alexandria-sc/alexandria-id-rs", tag = "v0.1.0" }
```

```rust
use alexandria_id::{AuthorizeOptions, Client, Config};

let client = Client::new(Config {
    issuer: "https://auth.alexandria.sc/realms/alexandria".into(),
    client_id: "hermes".into(),
    client_secret: Some(secret),
    redirect_uri: "https://hermes.alexandria.sc/auth/callback".into(),
})?;

// GET /auth/login
let state = alexandria_id::random_token();
let request = client.authorize(&state, &AuthorizeOptions::default()).await?;
// store (request.pkce_verifier, request.nonce) under `state`, redirect to request.url

// GET /auth/callback?code=…&state=…
let sign_in = client.exchange(&code, &pkce_verifier, &nonce).await?;
let person = sign_in.identity; // issuer + subject is the stable key
if !person.has_role("access") { /* 403 */ }

// GET /auth/logout
let url = client.logout_url(Some(&sign_in.id_token), Some("https://hermes.alexandria.sc/")).await?;
```

Store people by `issuer` + `subject`. To link accounts that exist from before, match on
`identity.verified_email()`, which is only `Some` when Alexandria ID verified the address.

Errors come in three kinds: `Config` (fix the deployment), `Unavailable` (Alexandria ID
could not be reached; try again later) and `Rejected` (start a new sign-in).

## Develop

```sh
cargo test
```

The tests run the whole flow against a stand-in provider (wiremock) with throwaway keys in
`tests/fixtures`.
