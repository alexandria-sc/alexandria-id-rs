//! The whole sign-in against a stand-in for Keycloak: discovery, keys, token endpoint.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use alexandria_id::{AuthorizeOptions, Client, Config, Error, Prompt, ServiceClient, ServiceConfig};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const CLIENT_ID: &str = "hermes";
const ACCESS_TOKEN: &str = "access-token-from-the-provider";

struct Key {
    kid: &'static str,
    pem: &'static [u8],
    n: &'static str,
}

const KEY_A: Key = Key {
    kid: "key-a",
    pem: include_bytes!("fixtures/key-a.pem"),
    n: include_str!("fixtures/key-a.n"),
};
const KEY_B: Key = Key {
    kid: "key-b",
    pem: include_bytes!("fixtures/key-b.pem"),
    n: include_str!("fixtures/key-b.n"),
};

fn jwks(keys: &[&Key]) -> Value {
    let keys: Vec<Value> = keys
        .iter()
        .map(|k| json!({"kid": k.kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": k.n, "e": "AQAB"}))
        .collect();
    json!({ "keys": keys })
}

/// Serves whatever key set the test currently holds, so a test can rotate keys.
#[derive(Clone)]
struct KeySet(Arc<Mutex<Value>>);

impl Respond for KeySet {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
    }
}

struct Provider {
    server: MockServer,
    keys: KeySet,
}

impl Provider {
    async fn start() -> Self {
        let server = MockServer::start().await;
        let issuer = format!("{}/realms/alexandria", server.uri());
        Mock::given(method("GET"))
            .and(path("/realms/alexandria/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/protocol/openid-connect/auth"),
                "token_endpoint": format!("{issuer}/protocol/openid-connect/token"),
                "jwks_uri": format!("{issuer}/protocol/openid-connect/certs"),
                "end_session_endpoint": format!("{issuer}/protocol/openid-connect/logout"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            })))
            .mount(&server)
            .await;
        let keys = KeySet(Arc::new(Mutex::new(jwks(&[&KEY_A]))));
        Mock::given(method("GET"))
            .and(path("/realms/alexandria/protocol/openid-connect/certs"))
            .respond_with(keys.clone())
            .mount(&server)
            .await;
        Self { server, keys }
    }

    fn issuer(&self) -> String {
        format!("{}/realms/alexandria", self.server.uri())
    }

    fn client(&self) -> Client {
        Client::new(Config {
            issuer: self.issuer(),
            client_id: CLIENT_ID.into(),
            client_secret: Some("secret".into()),
            redirect_uri: "https://hermes.example/auth/callback".into(),
        })
        .unwrap()
    }

    /// Makes the token endpoint answer with an ID token holding these claims, signed
    /// with `key`.
    async fn issue(&self, key: &Key, claims: Value) {
        let token = sign(key, claims);
        Mock::given(method("POST"))
            .and(path("/realms/alexandria/protocol/openid-connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": ACCESS_TOKEN,
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": token,
            })))
            .mount(&self.server)
            .await;
    }

    fn claims(&self, nonce: &str) -> Value {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        json!({
            "iss": self.issuer(),
            "aud": CLIENT_ID,
            "azp": CLIENT_ID,
            "sub": "4b1f6c0e-subject",
            "iat": now,
            "exp": now + 300,
            "nonce": nonce,
            "at_hash": at_hash(ACCESS_TOKEN),
            "email": "ada@acme.example",
            "email_verified": true,
            "name": "Ada Lovelace",
            "preferred_username": "ada@acme.example",
            "roles": ["access"],
            "org": "acme",
        })
    }

    /// A machine client's access-token claims: a service account on the client-credentials
    /// grant, carrying `org` and the roles its bounds hardcode. No nonce, no `at_hash`, and an
    /// audience that is not this client — the resource server authorizes on roles and org.
    fn machine_claims(&self) -> Value {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        json!({
            "iss": self.issuer(),
            "aud": "account",
            "azp": "athena-acme-plutus-billing",
            "sub": "service-account-athena-acme-plutus-billing",
            "iat": now,
            "exp": now + 300,
            "roles": ["billing-write"],
            "org": "acme",
        })
    }

    async fn jwks_fetches(&self) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with("/certs"))
            .count()
    }

    /// How many grants hit the token endpoint — discovery and JWKS use other paths, so a path
    /// ending `/token` is a grant.
    async fn token_posts(&self) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with("/token"))
            .count()
    }

    fn service_client(&self) -> ServiceClient {
        ServiceClient::new(ServiceConfig {
            issuer: self.issuer(),
            client_id: "pharos-plutus-billing".into(),
            client_secret: "service-secret".into(),
        })
        .unwrap()
    }

    /// Makes the token endpoint answer a client-credentials grant with this access token.
    async fn grant_service_token(&self, access_token: &str, expires_in: u64) {
        Mock::given(method("POST"))
            .and(path("/realms/alexandria/protocol/openid-connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
            })))
            .mount(&self.server)
            .await;
    }
}

fn sign(key: &Key, claims: Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(key.kid.into());
    jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(key.pem).unwrap(),
    )
    .unwrap()
}

fn at_hash(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..16])
}

fn query(url: &str) -> Vec<(String, String)> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

fn param<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn signs_in_and_reads_alexandria_claims() {
    let provider = Provider::start().await;
    let client = provider.client();

    let options = AuthorizeOptions {
        login_hint: Some("ada@acme.example".into()),
        prompt: Some(Prompt::SelectAccount),
    };
    let request = client.authorize("the-state", &options).await.unwrap();
    let pairs = query(&request.url);
    assert!(request.url.starts_with(&format!(
        "{}/protocol/openid-connect/auth?",
        provider.issuer()
    )));
    assert_eq!(param(&pairs, "state"), Some("the-state"));
    assert_eq!(param(&pairs, "client_id"), Some(CLIENT_ID));
    assert_eq!(param(&pairs, "nonce"), Some(request.nonce.as_str()));
    assert_eq!(param(&pairs, "code_challenge_method"), Some("S256"));
    assert_eq!(param(&pairs, "login_hint"), Some("ada@acme.example"));
    assert_eq!(param(&pairs, "prompt"), Some("select_account"));
    assert_eq!(param(&pairs, "scope"), Some("openid email profile"));

    let mut claims = provider.claims(&request.nonce);
    claims["impersonator"] = json!("staff-user-id");
    provider.issue(&KEY_A, claims).await;

    let sign_in = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await
        .unwrap();
    let identity = sign_in.identity;
    assert_eq!(identity.issuer, provider.issuer());
    assert_eq!(identity.subject, "4b1f6c0e-subject");
    assert_eq!(identity.verified_email(), Some("ada@acme.example"));
    assert_eq!(identity.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(identity.roles, vec!["access".to_string()]);
    assert_eq!(identity.org.as_deref(), Some("acme"));
    assert_eq!(identity.impersonator.as_deref(), Some("staff-user-id"));
    assert!(!sign_in.id_token.is_empty());

    // The PKCE verifier went to the token endpoint with the code.
    let requests = provider.server.received_requests().await.unwrap();
    let token_request = requests
        .iter()
        .find(|r| r.url.path().ends_with("/token"))
        .unwrap();
    let body: Vec<(String, String)> = url::form_urlencoded::parse(&token_request.body)
        .into_owned()
        .collect();
    assert_eq!(
        param(&body, "code_verifier"),
        Some(request.pkce_verifier.as_str())
    );
    assert_eq!(param(&body, "grant_type"), Some("authorization_code"));
}

#[tokio::test]
async fn missing_optional_claims_are_empty() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    let mut claims = provider.claims(&request.nonce);
    for name in ["roles", "org", "email_verified"] {
        claims.as_object_mut().unwrap().remove(name);
    }
    provider.issue(&KEY_A, claims).await;

    let identity = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await
        .unwrap()
        .identity;
    assert!(identity.roles.is_empty());
    assert_eq!(identity.org, None);
    assert_eq!(identity.impersonator, None);
    assert_eq!(identity.verified_email(), None);
}

#[tokio::test]
async fn a_different_nonce_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    provider
        .issue(&KEY_A, provider.claims("someone-elses-nonce"))
        .await;

    let result = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn a_token_for_another_client_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    let mut claims = provider.claims(&request.nonce);
    claims["aud"] = json!("athena");
    claims["azp"] = json!("athena");
    provider.issue(&KEY_A, claims).await;

    let result = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn an_expired_token_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    let mut claims = provider.claims(&request.nonce);
    claims["exp"] = json!(1_000_000_000);
    provider.issue(&KEY_A, claims).await;

    let result = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn a_mismatched_access_token_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    let mut claims = provider.claims(&request.nonce);
    claims["at_hash"] = json!(at_hash("a-different-access-token"));
    provider.issue(&KEY_A, claims).await;

    let result = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn a_rotated_key_is_fetched_once() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    assert_eq!(provider.jwks_fetches().await, 1);

    // Keycloak rotates to a new key after the client cached the old set.
    *provider.keys.0.lock().unwrap() = jwks(&[&KEY_B]);
    provider
        .issue(&KEY_B, provider.claims(&request.nonce))
        .await;

    let identity = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await
        .unwrap()
        .identity;
    assert_eq!(identity.subject, "4b1f6c0e-subject");
    assert_eq!(provider.jwks_fetches().await, 2);
}

#[tokio::test]
async fn a_token_signed_by_an_unknown_key_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    provider
        .issue(&KEY_B, provider.claims(&request.nonce))
        .await;

    let result = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn a_refused_code_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let request = client
        .authorize("s", &AuthorizeOptions::default())
        .await
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/realms/alexandria/protocol/openid-connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Code not valid",
        })))
        .mount(&provider.server)
        .await;

    let result = client
        .exchange("code", &request.pkce_verifier, &request.nonce)
        .await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn logout_ends_the_provider_session() {
    let provider = Provider::start().await;
    let client = provider.client();
    let id_token = sign(&KEY_A, provider.claims("n"));

    let url = client
        .logout_url(Some(&id_token), Some("https://hermes.example/"))
        .await
        .unwrap()
        .unwrap();
    assert!(url.starts_with(&format!(
        "{}/protocol/openid-connect/logout?",
        provider.issuer()
    )));
    let pairs = query(&url);
    assert_eq!(param(&pairs, "id_token_hint"), Some(id_token.as_str()));
    assert_eq!(param(&pairs, "client_id"), Some(CLIENT_ID));
    assert_eq!(
        param(&pairs, "post_logout_redirect_uri"),
        Some("https://hermes.example/")
    );
}

#[tokio::test]
async fn verifies_a_machine_access_token() {
    let provider = Provider::start().await;
    let client = provider.client();
    let token = sign(&KEY_A, provider.machine_claims());

    let identity = client.verify_access_token(&token).await.unwrap();
    assert_eq!(
        identity.subject,
        "service-account-athena-acme-plutus-billing"
    );
    assert_eq!(identity.roles, vec!["billing-write".to_string()]);
    assert_eq!(identity.org.as_deref(), Some("acme"));
    assert!(identity.has_role("billing-write"));
    // No sign-in claims: a machine token carries no email or name.
    assert_eq!(identity.verified_email(), None);
}

#[tokio::test]
async fn an_access_token_from_another_issuer_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let mut claims = provider.machine_claims();
    claims["iss"] = json!("https://evil.example/realms/alexandria");
    let token = sign(&KEY_A, claims);

    let result = client.verify_access_token(&token).await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn an_expired_access_token_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let mut claims = provider.machine_claims();
    claims["exp"] = json!(1_000_000_000);
    let token = sign(&KEY_A, claims);

    let result = client.verify_access_token(&token).await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn an_access_token_signed_by_an_unknown_key_is_rejected() {
    let provider = Provider::start().await; // serves KEY_A only
    let client = provider.client();
    let token = sign(&KEY_B, provider.machine_claims());

    let result = client.verify_access_token(&token).await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn a_rotated_key_verifies_an_access_token_after_one_refresh() {
    let provider = Provider::start().await;
    let client = provider.client();
    // A first verify primes the key cache with KEY_A.
    client
        .verify_access_token(&sign(&KEY_A, provider.machine_claims()))
        .await
        .unwrap();
    assert_eq!(provider.jwks_fetches().await, 1);

    // Keycloak rotates to KEY_B; the cached set no longer holds the signing key.
    *provider.keys.0.lock().unwrap() = jwks(&[&KEY_B]);
    let identity = client
        .verify_access_token(&sign(&KEY_B, provider.machine_claims()))
        .await
        .unwrap();
    assert_eq!(identity.org.as_deref(), Some("acme"));
    assert_eq!(provider.jwks_fetches().await, 2);
}

#[tokio::test]
async fn a_garbage_access_token_is_rejected() {
    let provider = Provider::start().await;
    let client = provider.client();
    let result = client.verify_access_token("not-a-jwt").await;
    assert!(matches!(result, Err(Error::Rejected(_))), "{result:?}");
}

#[tokio::test]
async fn an_unreachable_provider_is_unavailable() {
    // Nothing listens on this port: the client is still created, and sign-in says why it
    // cannot start.
    let client = Client::new(Config {
        issuer: "http://127.0.0.1:9/realms/alexandria".into(),
        client_id: CLIENT_ID.into(),
        client_secret: None,
        redirect_uri: "https://hermes.example/auth/callback".into(),
    })
    .unwrap();
    let result = client.authorize("s", &AuthorizeOptions::default()).await;
    assert!(matches!(result, Err(Error::Unavailable(_))), "{result:?}");
}

#[tokio::test]
async fn a_bad_issuer_is_a_configuration_error() {
    let result = Client::new(Config {
        issuer: "not a url".into(),
        client_id: CLIENT_ID.into(),
        client_secret: None,
        redirect_uri: "https://hermes.example/auth/callback".into(),
    });
    assert!(matches!(result, Err(Error::Config(_))));
}

#[tokio::test]
async fn fetches_and_caches_a_service_token() {
    let provider = Provider::start().await;
    provider.grant_service_token("service-access-token", 300).await;
    let client = provider.service_client();

    assert_eq!(client.token().await.unwrap(), "service-access-token");
    // A second call is served from the cache: no second grant.
    assert_eq!(client.token().await.unwrap(), "service-access-token");
    assert_eq!(provider.token_posts().await, 1);

    // The grant was a client-credentials grant carrying the client's id and secret.
    let requests = provider.server.received_requests().await.unwrap();
    let grant = requests
        .iter()
        .find(|r| r.url.path().ends_with("/token"))
        .unwrap();
    let body: Vec<(String, String)> = url::form_urlencoded::parse(&grant.body)
        .into_owned()
        .collect();
    assert_eq!(param(&body, "grant_type"), Some("client_credentials"));
    assert_eq!(param(&body, "client_id"), Some("pharos-plutus-billing"));
    assert_eq!(param(&body, "client_secret"), Some("service-secret"));
}

#[tokio::test]
async fn refetches_a_service_token_near_expiry() {
    let provider = Provider::start().await;
    // A token that expires within the refresh skew is due for renewal at once, so the next
    // call fetches a fresh one rather than reusing it.
    provider.grant_service_token("service-access-token", 1).await;
    let client = provider.service_client();

    client.token().await.unwrap();
    client.token().await.unwrap();
    assert_eq!(provider.token_posts().await, 2);
}

#[tokio::test]
async fn a_refused_service_client_is_a_configuration_error() {
    let provider = Provider::start().await;
    Mock::given(method("POST"))
        .and(path("/realms/alexandria/protocol/openid-connect/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "invalid_client",
            "error_description": "Invalid client or Invalid client credentials",
        })))
        .mount(&provider.server)
        .await;
    let client = provider.service_client();

    let result = client.token().await;
    assert!(matches!(result, Err(Error::Config(_))), "{result:?}");
}

#[tokio::test]
async fn an_unreachable_provider_yields_no_service_token() {
    let client = ServiceClient::new(ServiceConfig {
        issuer: "http://127.0.0.1:9/realms/alexandria".into(),
        client_id: "pharos-plutus-billing".into(),
        client_secret: "service-secret".into(),
    })
    .unwrap();
    let result = client.token().await;
    assert!(matches!(result, Err(Error::Unavailable(_))), "{result:?}");
}
