use anyhow::Context;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    pub kid: Option<String>,
    pub n: String,
    pub e: String,
}

#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
pub struct AccessClaims {
    pub email: Option<String>,
}

pub fn validate_with_key(
    jwt: &str,
    key: &DecodingKey,
    iss: &str,
    aud: &str,
) -> anyhow::Result<String> {
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&[aud]);
    v.set_issuer(&[iss]);
    let data = decode::<AccessClaims>(jwt, key, &v).context("jwt validation failed")?;
    data.claims.email.context("no email claim in Access JWT")
}

pub struct AccessValidator {
    team_domain: String,
    aud: String,
    jwks: Mutex<Option<(Instant, Vec<Jwk>)>>,
}

const JWKS_TTL: Duration = Duration::from_secs(12 * 3600);

impl AccessValidator {
    pub fn new(team_domain: String, aud: String) -> Self {
        AccessValidator {
            team_domain,
            aud,
            jwks: Mutex::new(None),
        }
    }

    fn fetch_jwks(&self) -> anyhow::Result<Vec<Jwk>> {
        let url = format!("https://{}/cdn-cgi/access/certs", self.team_domain);
        let body = ureq::get(&url)
            .call()
            .map_err(|e| anyhow::anyhow!("GET {url}: {e}"))?
            .into_string()?;
        let jwks: Jwks = serde_json::from_str(&body).context("parsing JWKS")?;
        Ok(jwks.keys)
    }

    fn keys(&self, force: bool) -> anyhow::Result<Vec<Jwk>> {
        let mut guard = self.jwks.lock().unwrap();
        let fresh = matches!(&*guard, Some((t, _)) if t.elapsed() < JWKS_TTL);
        if force || !fresh {
            let keys = self.fetch_jwks()?;
            *guard = Some((Instant::now(), keys));
        }
        Ok(guard.as_ref().unwrap().1.clone())
    }

    pub fn validate(&self, jwt: &str) -> anyhow::Result<String> {
        let header = decode_header(jwt).context("bad jwt header")?;
        let iss = format!("https://{}", self.team_domain);
        for force in [false, true] {
            let keys = self.keys(force)?;
            let candidates: Vec<&Jwk> = match &header.kid {
                Some(kid) => keys
                    .iter()
                    .filter(|k| k.kid.as_deref() == Some(kid))
                    .collect(),
                None => keys.iter().collect(),
            };
            for k in candidates {
                if let Ok(key) = DecodingKey::from_rsa_components(&k.n, &k.e) {
                    if let Ok(email) = validate_with_key(jwt, &key, &iss, &self.aud) {
                        return Ok(email);
                    }
                }
            }
        }
        anyhow::bail!("no JWKS key validated the token")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde::Serialize;

    #[derive(Serialize)]
    struct Claims {
        aud: Vec<String>,
        iss: String,
        email: String,
        exp: usize,
    }

    fn keypair() -> (Vec<u8>, Vec<u8>) {
        let dir = std::env::temp_dir().join(format!("authd-jwt-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let priv_p = dir.join("k.pem");
        let pub_p = dir.join("k.pub.pem");
        assert!(std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "openssl genrsa -out {} 2048 && openssl rsa -in {} -pubout -out {}",
                priv_p.display(),
                priv_p.display(),
                pub_p.display()
            ))
            .status()
            .unwrap()
            .success());
        let pair = (std::fs::read(&priv_p).unwrap(), std::fs::read(&pub_p).unwrap());
        std::fs::remove_dir_all(&dir).ok();
        pair
    }

    #[test]
    fn accepts_valid_token_returns_email() {
        let (privk, pubk) = keypair();
        let claims = Claims {
            aud: vec!["AUD1".into()],
            iss: "https://example-team.cloudflareaccess.com".into(),
            email: "alice@example.com".into(),
            exp: (chrono::Utc::now().timestamp() + 600) as usize,
        };
        let jwt = encode(
            &Header::new(Algorithm::RS256),
            &claims,
            &EncodingKey::from_rsa_pem(&privk).unwrap(),
        )
        .unwrap();
        let key = jsonwebtoken::DecodingKey::from_rsa_pem(&pubk).unwrap();
        let email = validate_with_key(
            &jwt,
            &key,
            "https://example-team.cloudflareaccess.com",
            "AUD1",
        )
        .unwrap();
        assert_eq!(email, "alice@example.com");
    }

    #[test]
    fn rejects_wrong_aud_and_wrong_iss_and_expired() {
        let (privk, pubk) = keypair();
        let key = jsonwebtoken::DecodingKey::from_rsa_pem(&pubk).unwrap();
        let enc = EncodingKey::from_rsa_pem(&privk).unwrap();
        let good_exp = (chrono::Utc::now().timestamp() + 600) as usize;
        let mk = |aud: &str, iss: &str, exp: usize| {
            encode(
                &Header::new(Algorithm::RS256),
                &Claims {
                    aud: vec![aud.into()],
                    iss: iss.into(),
                    email: "alice@example.com".into(),
                    exp,
                },
                &enc,
            )
            .unwrap()
        };
        let iss = "https://example-team.cloudflareaccess.com";
        assert!(validate_with_key(&mk("WRONG", iss, good_exp), &key, iss, "AUD1").is_err());
        assert!(validate_with_key(&mk("AUD1", "https://evil.example", good_exp), &key, iss, "AUD1").is_err());
        assert!(validate_with_key(&mk("AUD1", iss, 1000), &key, iss, "AUD1").is_err());
    }
}
