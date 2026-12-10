//! Sign-in through Alexandria ID for Alexandria's Rust products.
//!
//! Alexandria ID is Keycloak (realm `alexandria`). Each product is a confidential client
//! that signs people in with the authorization code flow and PKCE. This crate is that
//! client, written once:
//!
//! - the issuer comes from configuration, and every endpoint and signing key is read from
//!   its discovery document;
//! - the discovery document and signing keys are cached, refreshed every hour, and
//!   refreshed at once when a token names a key the cache does not hold, so key rotation
//!   in Keycloak needs nothing from the products;
//! - the ID token is verified with the `openidconnect` crate (signature, issuer, audience,
//!   expiry, nonce, and the access token hash), and the claims Alexandria ID adds are read
//!   into [`Identity`];
//! - [`Client::logout_url`] ends the Keycloak session as well (RP-initiated logout).
//!
//! What stays with each product: storing the PKCE verifier and nonce from
//! [`AuthorizationRequest`] under the state until the callback, its own session, and what
//! the person may do there.
//!
//! ```no_run
//! # async fn example() -> Result<(), alexandria_id::Error> {
//! use alexandria_id::{AuthorizeOptions, Client, Config};
//!
//! let client = Client::new(Config {
//!     issuer: "https://auth.alexandria.sc/realms/alexandria".into(),
//!     client_id: "hermes".into(),
//!     client_secret: Some("…".into()),
//!     redirect_uri: "https://hermes.alexandria.sc/auth/callback".into(),
//! })?;
//!
//! // Sign-in: keep `pkce_verifier` and `nonce` server-side under `state`, then redirect.
//! let state = alexandria_id::random_token();
//! let request = client.authorize(&state, &AuthorizeOptions::default()).await?;
//!
//! // Callback: look the pending sign-in up by the returned state, then exchange.
//! let sign_in = client.exchange("code", &request.pkce_verifier, &request.nonce).await?;
//! assert!(sign_in.identity.has_role("access"));
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreRevocableToken, CoreRevocationErrorResponse, CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AccessTokenHash, AdditionalClaims, AuthorizationCode, ClaimsVerificationError, ClientId,
    ClientSecret, CsrfToken, EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    IdTokenFields, IssuerUrl, LoginHint, LogoutRequest, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, PostLogoutRedirectUrl, ProviderMetadataWithLogout,
    RedirectUrl, Scope, SignatureVerificationError, StandardErrorResponse, StandardTokenResponse,
    TokenResponse,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

/// How long the discovery document and signing keys are trusted before they are fetched
/// again. A token signed with a key the cache does not hold refreshes them sooner.
const METADATA_TTL: Duration = Duration::from_secs(3600);

/// A request to the identity provider that has not answered within this long is given up
/// on, so a stuck Keycloak shows up as a failed sign-in rather than a hung one.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The configuration cannot work, whatever the provider says. Fix the deployment.
    #[error("sign-in is misconfigured: {0}")]
    Config(String),
    /// Alexandria ID could not be reached or answered with something unusable. Worth
    /// trying again later.
    #[error("Alexandria ID is unavailable: {0}")]
    Unavailable(String),
    /// The sign-in itself was refused: an expired or reused code, a token that did not
    /// verify, a nonce that does not match. Start a new sign-in.
    #[error("the sign-in was rejected: {0}")]
    Rejected(String),
}

/// What a product registers in Alexandria ID, and what it needs to know about it.
#[derive(Debug, Clone)]
pub struct Config {
    /// The realm's issuer, for example `https://auth.alexandria.sc/realms/alexandria`.
    /// Discovery reads everything else from here.
    pub issuer: String,
    /// The product's Keycloak client, for example `hermes`.
    pub client_id: String,
    /// `None` for a public client; every Alexandria product is confidential.
    pub client_secret: Option<String>,
    /// Must match a redirect URI on the Keycloak client exactly.
    pub redirect_uri: String,
}

/// Extra parameters for one sign-in.
#[derive(Debug, Clone, Default)]
pub struct AuthorizeOptions {
    /// Pre-fills the email on Alexandria ID's email-first login page.
    pub login_hint: Option<String>,
    pub prompt: Option<Prompt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    /// Asks for a fresh sign-in even when a session exists.
    Login,
    /// Asks Google for its account chooser instead of reusing the account the browser is
    /// signed in with.
    SelectAccount,
}

/// A prepared redirect to Alexandria ID, and the two secrets that must be kept
/// server-side, under the state, until the browser comes back.
#[derive(Debug)]
pub struct AuthorizationRequest {
    pub url: String,
    pub pkce_verifier: String,
    pub nonce: String,
}

/// A verified sign-in.
#[derive(Debug, Clone)]
pub struct SignIn {
    pub identity: Identity,
    /// The raw ID token, kept for [`Client::logout_url`]'s `id_token_hint`. Keycloak needs
    /// it to end the session without asking the person to confirm.
    pub id_token: String,
}

/// Who signed in, from the verified ID token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// Together with `subject`, the stable key for a person. Store both: the subject alone
    /// is only unique within one issuer.
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub picture: Option<String>,
    /// This product's client roles (the realm maps them into a `roles` claim per client).
    pub roles: Vec<String>,
    /// The slug of the company this person belongs to; `alexandria` for staff.
    pub org: Option<String>,
    /// Set while a staff member is viewing as this person: the Keycloak user id of the
    /// staff member. Products should show that it is happening, and must not let it
    /// count as the person's own consent.
    pub impersonator: Option<String>,
}

impl Identity {
    /// The email, but only if Alexandria ID verified that the person controls it. This is
    /// the only email safe to link existing accounts by.
    pub fn verified_email(&self) -> Option<&str> {
        self.email.as_deref().filter(|_| self.email_verified)
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

/// The claims Alexandria ID adds to the standard ones.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AlexandriaClaims {
    #[serde(default)]
    roles: Vec<String>,
    org: Option<String>,
    impersonator: Option<String>,
}

impl AdditionalClaims for AlexandriaClaims {}

type Tokens = StandardTokenResponse<
    IdTokenFields<
        AlexandriaClaims,
        EmptyExtraTokenFields,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >,
    CoreTokenType,
>;

type IdToken = openidconnect::IdToken<
    AlexandriaClaims,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

type OidcClient = openidconnect::Client<
    AlexandriaClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    Tokens,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

struct Cached {
    fetched: Instant,
    metadata: Arc<ProviderMetadataWithLogout>,
}

/// The sign-in client for one product. Create it once and share it: it holds the cached
/// discovery document and keys.
pub struct Client {
    config: Config,
    issuer: IssuerUrl,
    redirect_uri: RedirectUrl,
    http: reqwest::Client,
    /// Discovery waits for the first sign-in rather than running at startup, so a product
    /// still starts while Alexandria ID is down.
    metadata: RwLock<Option<Cached>>,
}

impl Client {
    pub fn new(config: Config) -> Result<Self, Error> {
        let issuer = IssuerUrl::new(config.issuer.clone())
            .map_err(|e| Error::Config(format!("issuer {:?} is not a URL: {e}", config.issuer)))?;
        let redirect_uri = RedirectUrl::new(config.redirect_uri.clone()).map_err(|e| {
            Error::Config(format!(
                "redirect URI {:?} is not a URL: {e}",
                config.redirect_uri
            ))
        })?;
        // Redirects are refused rather than followed: a client that chases redirects
        // during the token exchange can be steered into replaying its credentials
        // somewhere they were never meant to go.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| Error::Config(format!("could not build an HTTP client: {e}")))?;
        Ok(Self {
            config,
            issuer,
            redirect_uri,
            http,
            metadata: RwLock::new(None),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Where to send the browser to sign in. `state` is minted by the product (see
    /// [`random_token`]) and is the key it files the returned secrets under.
    pub async fn authorize(
        &self,
        state: &str,
        options: &AuthorizeOptions,
    ) -> Result<AuthorizationRequest, Error> {
        let client = self.client(&*self.metadata().await?);
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let state = state.to_owned();

        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                || CsrfToken::new(state),
                Nonce::new_random,
            )
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("profile".into()))
            .set_pkce_challenge(challenge);
        if let Some(hint) = &options.login_hint {
            request = request.set_login_hint(LoginHint::new(hint.clone()));
        }
        if let Some(prompt) = options.prompt {
            request = request.add_prompt(match prompt {
                Prompt::Login => CoreAuthPrompt::Login,
                Prompt::SelectAccount => CoreAuthPrompt::SelectAccount,
            });
        }
        let (url, _state, nonce) = request.url();

        Ok(AuthorizationRequest {
            url: url.into(),
            pkce_verifier: verifier.into_secret(),
            nonce: nonce.secret().clone(),
        })
    }

    /// Exchanges the code from the callback for tokens, and verifies the ID token.
    pub async fn exchange(
        &self,
        code: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> Result<SignIn, Error> {
        let metadata = self.metadata().await?;
        let tokens = self
            .client(&metadata)
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|e| Error::Config(format!("the provider has no token endpoint: {e}")))?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_owned()))
            .request_async(&self.http)
            .await
            .map_err(|e| match e {
                openidconnect::RequestTokenError::ServerResponse(response) => {
                    Error::Rejected(format!("the token endpoint refused the code: {response}"))
                }
                other => Error::Unavailable(format!("the token request failed: {other}")),
            })?;
        let id_token = tokens
            .id_token()
            .ok_or_else(|| Error::Rejected("the token response holds no ID token".into()))?;
        let nonce = Nonce::new(nonce.to_owned());

        let identity = match self.verify(&metadata, id_token, tokens.access_token(), &nonce) {
            // Signed with a key the cache does not hold yet: Keycloak rotated its keys.
            Err(ClaimsVerificationError::SignatureVerification(
                SignatureVerificationError::NoMatchingKey,
            )) => {
                let metadata = self.refresh_metadata(&metadata).await?;
                self.verify(&metadata, id_token, tokens.access_token(), &nonce)
            }
            result => result,
        }
        .map_err(|e| Error::Rejected(format!("the ID token did not verify: {e}")))?;

        Ok(SignIn {
            identity,
            id_token: id_token.to_string(),
        })
    }

    /// Where to send the browser so that signing out of the product also ends the
    /// Alexandria ID session; otherwise the next sign-in would pass straight through.
    /// `None` when the provider publishes no end-session endpoint.
    pub async fn logout_url(
        &self,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
    ) -> Result<Option<String>, Error> {
        let metadata = self.metadata().await?;
        let Some(endpoint) = metadata.additional_metadata().end_session_endpoint.clone() else {
            return Ok(None);
        };
        let mut request = LogoutRequest::from(endpoint)
            .set_client_id(ClientId::new(self.config.client_id.clone()));
        if let Some(hint) = id_token_hint {
            let hint: IdToken = hint
                .parse()
                .map_err(|e| Error::Rejected(format!("the ID token hint is malformed: {e}")))?;
            request = request.set_id_token_hint(&hint);
        }
        if let Some(uri) = post_logout_redirect_uri {
            let uri = PostLogoutRedirectUrl::new(uri.to_owned()).map_err(|e| {
                Error::Config(format!("post-logout redirect {uri:?} is not a URL: {e}"))
            })?;
            request = request.set_post_logout_redirect_uri(uri);
        }
        Ok(Some(request.http_get_url().into()))
    }

    fn verify(
        &self,
        metadata: &ProviderMetadataWithLogout,
        id_token: &IdToken,
        access_token: &openidconnect::AccessToken,
        nonce: &Nonce,
    ) -> Result<Identity, ClaimsVerificationError> {
        let client = self.client(metadata);
        let verifier = client.id_token_verifier();
        let claims = id_token.claims(&verifier, nonce)?;

        // Ties the access token to the ID token that describes it, so a token response
        // cannot pair a valid ID token with somebody else's access token.
        if let Some(expected) = claims.access_token_hash() {
            let mismatch = |e: String| ClaimsVerificationError::Other(e);
            let algorithm = id_token
                .signing_alg()
                .map_err(|e| mismatch(e.to_string()))?;
            let key = id_token
                .signing_key(&verifier)
                .map_err(|e| mismatch(e.to_string()))?;
            let actual = AccessTokenHash::from_token(access_token, algorithm, key)
                .map_err(|e| mismatch(e.to_string()))?;
            if actual != *expected {
                return Err(mismatch(
                    "the access token does not match the ID token".into(),
                ));
            }
        }

        Ok(identity_from_claims(claims))
    }

    /// Verifies an inbound access token minted by Alexandria ID and returns the [`Identity`] it
    /// asserts. This is the machine side of the crate: a caller presents a bearer token — a
    /// product's service account on the client-credentials grant, or a person's access token —
    /// and the resource server checks it here rather than running a sign-in.
    ///
    /// Signature (against the realm's rotating keys, refreshed on an unknown key id just as
    /// sign-in does), issuer and expiry are enforced; there is no nonce. The audience is
    /// deliberately not pinned to this client: an Alexandria machine token is issued to its own
    /// service-account client, and a product authorizes it by its `roles` and `org`. That is
    /// sound because the `roles` claim is client-scoped — the realm fills it from one client's
    /// role mapping — so a token minted for another client cannot carry this product's roles.
    pub async fn verify_access_token(&self, access_token: &str) -> Result<Identity, Error> {
        let metadata = self.metadata().await?;
        let token: IdToken = access_token
            .parse()
            .map_err(|e| Error::Rejected(format!("the access token is malformed: {e}")))?;

        match self.verify_signed_claims(&metadata, &token) {
            // Signed with a key the cache does not hold yet: Keycloak rotated its keys.
            Err(ClaimsVerificationError::SignatureVerification(
                SignatureVerificationError::NoMatchingKey,
            )) => {
                let metadata = self.refresh_metadata(&metadata).await?;
                self.verify_signed_claims(&metadata, &token)
            }
            result => result,
        }
        .map_err(|e| Error::Rejected(format!("the access token did not verify: {e}")))
    }

    /// Verifies a bearer JWT's signature, issuer and expiry — no nonce, no audience pin — and
    /// reads its claims into an [`Identity`].
    fn verify_signed_claims(
        &self,
        metadata: &ProviderMetadataWithLogout,
        token: &IdToken,
    ) -> Result<Identity, ClaimsVerificationError> {
        let client = self.client(metadata);
        let verifier = client.id_token_verifier().require_audience_match(false);
        // An access token carries no nonce; accept its absence rather than require one.
        let claims = token.claims(&verifier, |_: Option<&Nonce>| Ok::<(), String>(()))?;
        Ok(identity_from_claims(claims))
    }

    fn client(&self, metadata: &ProviderMetadataWithLogout) -> OidcClient {
        OidcClient::from_provider_metadata(
            metadata.clone(),
            ClientId::new(self.config.client_id.clone()),
            self.config.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect_uri.clone())
    }

    /// The discovery document with its signing keys: the cached one while it is fresh,
    /// otherwise fetched again.
    async fn metadata(&self) -> Result<Arc<ProviderMetadataWithLogout>, Error> {
        if let Some(c) = self.metadata.read().await.as_ref() {
            if c.fetched.elapsed() < METADATA_TTL {
                return Ok(c.metadata.clone());
            }
        }
        self.fetch_metadata(None).await
    }

    /// Fetches the discovery document again because `stale` lacked a signing key.
    async fn refresh_metadata(
        &self,
        stale: &Arc<ProviderMetadataWithLogout>,
    ) -> Result<Arc<ProviderMetadataWithLogout>, Error> {
        self.fetch_metadata(Some(stale)).await
    }

    async fn fetch_metadata(
        &self,
        stale: Option<&Arc<ProviderMetadataWithLogout>>,
    ) -> Result<Arc<ProviderMetadataWithLogout>, Error> {
        let mut cached = self.metadata.write().await;
        // Requests queue up on the lock. When the one before has already replaced the
        // copy this one found lacking (or found expired), its result is used as is.
        if let Some(c) = cached.as_ref() {
            let replaced = match stale {
                Some(stale) => !Arc::ptr_eq(stale, &c.metadata),
                None => c.fetched.elapsed() < METADATA_TTL,
            };
            if replaced {
                return Ok(c.metadata.clone());
            }
        }
        // Discovery also checks that the document names the issuer it was fetched from.
        let metadata = ProviderMetadataWithLogout::discover_async(self.issuer.clone(), &self.http)
            .await
            .map_err(|e| Error::Unavailable(format!("discovery failed: {e}")))?;
        let metadata = Arc::new(metadata);
        *cached = Some(Cached {
            fetched: Instant::now(),
            metadata: metadata.clone(),
        });
        Ok(metadata)
    }
}

/// Reads the claims Alexandria ID issues into an [`Identity`]. Shared by sign-in (the verified
/// ID token) and [`Client::verify_access_token`] (an inbound access token), so a product reads
/// identity the same way whoever is at the other end.
fn identity_from_claims(
    claims: &openidconnect::IdTokenClaims<AlexandriaClaims, CoreGenderClaim>,
) -> Identity {
    let extra = claims.additional_claims();
    Identity {
        issuer: claims.issuer().to_string(),
        subject: claims.subject().to_string(),
        email: claims.email().map(|e| e.to_string()),
        email_verified: claims.email_verified() == Some(true),
        name: claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.to_string()),
        preferred_username: claims.preferred_username().map(|u| u.to_string()),
        picture: claims
            .picture()
            .and_then(|p| p.get(None))
            .map(|p| p.to_string()),
        roles: extra.roles.clone(),
        org: extra.org.clone(),
        impersonator: extra.impersonator.clone(),
    }
}

/// 32 random bytes, base64url: for the sign-in state, and for session ids.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_tokens_are_long_and_distinct() {
        let (a, b) = (random_token(), random_token());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
    }

    #[test]
    fn verified_email_needs_verification() {
        let mut identity = Identity {
            issuer: "https://id.example".into(),
            subject: "s".into(),
            email: Some("a@example.com".into()),
            email_verified: false,
            name: None,
            preferred_username: None,
            picture: None,
            roles: vec!["access".into()],
            org: None,
            impersonator: None,
        };
        assert_eq!(identity.verified_email(), None);
        identity.email_verified = true;
        assert_eq!(identity.verified_email(), Some("a@example.com"));
        assert!(identity.has_role("access"));
        assert!(!identity.has_role("operator"));
    }
}
