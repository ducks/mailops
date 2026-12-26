//! Shared bounded transport for the two inventory adapters. Callers construct only
//! allowlisted reads and sign again on every attempt.
use super::*;
use reqwest::{Client, RequestBuilder};
use serde::de::DeserializeOwned;
use std::time::{Duration, SystemTime};

pub fn client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| "cannot build inventory client".into())
}
pub async fn read<T: DeserializeOwned>(
    mut build: impl FnMut() -> Result<RequestBuilder>,
) -> Result<T> {
    for attempt in 0..=2 {
        let mut response = build()?.send().await.map_err(|e| {
            if e.is_timeout() {
                "inventory timeout"
            } else {
                "inventory transport failure"
            }
        })?;
        let code = response.status().as_u16();
        if matches!(code, 429 | 500 | 502 | 503 | 504) && attempt < 2 {
            let delay = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| {
                    v.parse::<u64>().ok().map(Duration::from_secs).or_else(|| {
                        httpdate::parse_http_date(v)
                            .ok()
                            .map(|t| t.duration_since(SystemTime::now()).unwrap_or_default())
                    })
                })
                .unwrap_or_default()
                .max(Duration::from_secs(1 << attempt));
            if delay <= Duration::from_secs(10) {
                tokio::time::sleep(delay).await;
                continue;
            }
        }
        let reason = response
            .headers()
            .get("x-amzn-errortype")
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.split(':').next());
        if matches!(reason, Some("ExpiredToken" | "ExpiredTokenException")) {
            return Err("AWS session expired; refresh temporary credentials".into());
        }
        match code {
            200 => {}
            401 | 403 => return Err("provider authentication or permission denied".into()),
            404 => {
                return Err(
                    "identity disappeared or endpoint unavailable; inventory incomplete".into(),
                );
            }
            429 => return Err("rate limited (429), try later".into()),
            _ => return Err(format!("inventory HTTP error {code}")),
        }
        if !response
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
            })
        {
            return Err("expected JSON inventory".into());
        }
        // Bound untrusted pages even with chunked transfer encoding. Parse the
        // schema from bytes so duplicate JSON fields cannot mask one another.
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            if e.is_timeout() {
                "inventory timeout"
            } else {
                "incomplete response"
            }
        })? {
            if bytes.len() + chunk.len() > 16 * 1024 * 1024 {
                return Err("inventory response exceeds 16 MiB".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| "invalid inventory JSON")?;
        if value
            .get("ErrorCode")
            .is_some_and(|n| n.as_u64() != Some(0))
            || value.get("__type").is_some()
        {
            return Err("provider returned an inventory error".into());
        }
        return serde_json::from_slice(&bytes).map_err(|_| "malformed inventory response".into());
    }
    Err("inventory retries exhausted".into())
}
pub fn selector(s: &str, domain: &str) -> Result<String> {
    let s = s.to_ascii_lowercase();
    if !mailops_core::domain(&format!("{s}.x")) || s.len() + domain.len() + 12 > 253 {
        return Err("invalid DKIM selector".into());
    }
    Ok(s)
}

// No endpoint override is read by normal builds. Even in test builds this
// transport accepts only a numeric loopback port and hardwired dummy credentials.
#[cfg(feature = "fixture-transport")]
pub fn fixture(key: &str) -> Result<Option<String>> {
    std::env::var_os(key)
        .map(|s| {
            s.to_str()
                .and_then(|s| s.parse::<u16>().ok())
                .map(|port| format!("http://127.0.0.1:{port}"))
                .ok_or_else(|| "invalid fixture port".into())
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn timeout_has_no_credential_or_automatic_retry() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/inventory", server.local_addr().unwrap());
        let http = client().unwrap();
        let attempts = std::cell::Cell::new(0);
        let pending = read::<serde_json::Value>(|| {
            attempts.set(attempts.get() + 1);
            Ok(http
                .get(&url)
                .header("X-Postmark-Account-Token", "secret-fixture"))
        });
        tokio::pin!(pending);
        let (_connection, _) = tokio::select! {
            result=server.accept()=>result.unwrap(),
            _=&mut pending=>panic!("request never reached fixture"),
        };
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(pending.await.unwrap_err(), "inventory timeout");
        assert_eq!(attempts.get(), 1);
    }
    #[tokio::test]
    async fn bad_media_type_and_expired_session_return_safe_errors() {
        for (status, headers, message) in [
            (
                "200 OK",
                "Content-Type: text/html",
                "expected JSON inventory",
            ),
            (
                "403 Denied",
                "x-amzn-errortype: ExpiredTokenException",
                "AWS session expired",
            ),
            (
                "302 Found",
                "Location: http://127.0.0.1:1/private",
                "HTTP error 302",
            ),
        ] {
            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/inventory", server.local_addr().unwrap());
            let http = client().unwrap();
            let (response, ()) =
                tokio::join!(read::<serde_json::Value>(|| Ok(http.get(&url))), async {
                    let (mut socket, _) = server.accept().await.unwrap();
                    let mut buf = [0; 2048];
                    let _ = socket.read(&mut buf).await.unwrap();
                    socket
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\n{headers}\r\nContent-Length: 6\r\n\r\nsecret"
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                });
            let error = response.unwrap_err();
            assert!(error.contains(message) && !error.contains("secret"));
        }
    }
}
