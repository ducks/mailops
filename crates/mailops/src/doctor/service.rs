//! Implicit TLS only. No STARTTLS fallback, mailbox selection, submission or retries.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::Arc;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, pki_types::ServerName},
};
use x509_parser::prelude::*;

type ResultItem = (Status, String);
type Probe<T> = std::result::Result<T, ResultItem>;
fn unknown() -> ResultItem {
    (Unknown, "Service unavailable or unexpected response".into())
}
fn expired() -> ResultItem {
    (Unknown, "Service check timed out".into())
}

#[allow(
    deprecated,
    reason = "Share reqwest's ring backend rather than linking two crypto providers"
)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
async fn secure<T: AsyncRead + AsyncWrite + Unpin>(
    tcp: T,
    host: &str,
    roots: rustls::RootCertStore,
    imap: bool,
) -> Probe<(BufReader<tokio_rustls::client::TlsStream<T>>, ResultItem)> {
    let server = ServerName::try_from(host.to_owned())
        .map_err(|_| (Fail, "Invalid TLS server name".into()))?;
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| unknown())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(server, tcp)
        .await
        .map_err(
            |e| match e.get_ref().and_then(|v| v.downcast_ref::<rustls::Error>()) {
                Some(rustls::Error::InvalidCertificate(_)) => (
                    Fail,
                    "Certificate verification failed (name, trust or validity period)".into(),
                ),
                _ => unknown(),
            },
        )?;
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|v| v.first())
        .ok_or_else(unknown)?;
    let (_, x) = X509Certificate::from_der(cert.as_ref()).map_err(|_| unknown())?;
    let days = (x.validity().not_after.timestamp() - ASN1Time::now().timestamp()) / 86400;
    let mut stream = BufReader::new(tls);
    greeting(&mut stream, imap).await?;
    Ok((
        stream,
        (
            if days < 30 { Warn } else { Pass },
            format!("Verified TLS and service greeting, leaf expires in {days} days"),
        ),
    ))
}

pub(super) fn public_roots() -> rustls::RootCertStore {
    rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

pub(super) async fn inspect(
    service: Option<&Service>,
    imap: bool,
    login: bool,
    limit: Duration,
    roots: fn() -> rustls::RootCertStore,
) -> (ResultItem, ResultItem) {
    let skip = (Skip, "Service disabled or offline".to_string());
    let Some(s) = service else {
        return (skip.clone(), skip);
    };
    let auth = login && s.authenticate;
    let port = s.port.unwrap_or(if imap { 993 } else { 465 });
    let connect = async {
        let tcp = TcpStream::connect((s.host.as_str(), port))
            .await
            .map_err(|_| unknown())?;
        secure(tcp, &s.host, roots(), imap).await
    };
    let (mut stream, connection) = match timeout(limit, connect)
        .await
        .unwrap_or_else(|_| Err(expired()))
    {
        Ok(v) => v,
        Err(e) => return (e.clone(), if auth { e } else { skip }),
    };
    if !auth {
        return (
            connection,
            (Skip, "Login not requested or configured".into()),
        );
    }
    let attempt = async {
        let scheme = if imap { "imap" } else { "smtp" };
        let resolve = |env: &Option<String>| Account {
            region: None,
            profile: None,
            kind: scheme.into(),
            api_key_env: env.clone().unwrap_or_default(),
            base_url: Some(format!("{scheme}s://{}:{port}", s.host)),
        };
        let missing = || (Fail, "Service credential unavailable".into());
        let user = mailops_provider::credential(&resolve(&s.username_env))
            .await
            .map_err(|_| missing())?;
        let secret = mailops_provider::credential(&resolve(&s.password_env))
            .await
            .map_err(|_| missing())?;
        if user.contains('\0') || secret.contains('\0') {
            return Err(missing());
        }
        authenticate(&mut stream, imap, &user, &secret).await
    };
    let result = timeout(limit, attempt)
        .await
        .unwrap_or_else(|_| Err(expired()))
        .unwrap_or_else(|e| e);
    (connection, result)
}

async fn line(stream: &mut (impl AsyncRead + Unpin)) -> Probe<String> {
    // One bounded line. Never include even an error response in diagnostics.
    let mut out = String::new();
    let mut input = BufReader::with_capacity(1, stream.take(8192));
    input.read_line(&mut out).await.map_err(|_| unknown())?;
    if !out.ends_with("\r\n") {
        return Err(unknown());
    }
    Ok(out.trim_end().to_ascii_uppercase())
}
async fn greeting(stream: &mut (impl AsyncRead + Unpin), imap: bool) -> Probe<()> {
    for _ in 0..32 {
        let l = line(stream).await?;
        if (imap && l.starts_with("* OK ")) || (!imap && l.starts_with("220 ")) {
            return Ok(());
        }
        if imap || !l.starts_with("220-") {
            break;
        }
    }
    Err(unknown())
}
async fn send(stream: &mut (impl AsyncWrite + Unpin), msg: &str) -> Probe<()> {
    stream
        .write_all(msg.as_bytes())
        .await
        .map_err(|_| unknown())?;
    stream.flush().await.map_err(|_| unknown())
}
async fn authenticate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    imap: bool,
    user: &str,
    secret: &str,
) -> Probe<ResultItem> {
    send(
        stream,
        if imap {
            "a CAPABILITY\r\n"
        } else {
            "EHLO [127.0.0.1]\r\n"
        },
    )
    .await?;
    let mut plain = false;
    let mut complete = false;
    for _ in 0..64 {
        let l = line(stream).await?;
        if imap {
            if l.starts_with("* CAPABILITY ") {
                plain |= l.split_whitespace().any(|v| v == "AUTH=PLAIN")
            }
            complete = l.starts_with("A OK ");
            if !complete && !l.starts_with("* ") {
                return Err(unknown());
            }
        } else {
            if !l.starts_with("250-") && !l.starts_with("250 ") {
                return Err(unknown());
            }
            if let Some(methods) = l[4..].strip_prefix("AUTH ") {
                plain |= methods.split_whitespace().any(|m| m == "PLAIN")
            }
            complete = l.starts_with("250 ");
        }
        if complete {
            break;
        }
    }
    if !complete {
        return Err(unknown());
    }
    if !plain {
        return Ok((Skip, "Server does not advertise AUTH PLAIN".into()));
    }
    let payload = STANDARD.encode(format!("\0{user}\0{secret}"));
    if imap {
        send(stream, "b AUTHENTICATE PLAIN\r\n").await?;
        if !line(stream).await?.starts_with('+') {
            return Err(unknown());
        }
        send(stream, &format!("{payload}\r\n")).await?;
    } else {
        send(stream, &format!("AUTH PLAIN {payload}\r\n")).await?;
    }
    let answer = line(stream).await?;
    if (imap && answer.starts_with("B OK ")) || (!imap && answer.starts_with("235 ")) {
        Ok((Pass, "Authentication accepted".into()))
    } else if (imap && answer.starts_with("B NO [AUTHENTICATIONFAILED]"))
        || (!imap && answer.starts_with("535 "))
    {
        Ok((Fail, "Authentication rejected".into()))
    } else {
        Err(unknown())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn verifies_certificate_chain_hostname_expiry_and_protocol_greeting() {
        let pair = rcgen::generate_simple_self_signed(vec!["imap.example.org".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pair.cert.der().clone()], key.into())
            .unwrap();
        let accept = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        for (name, trusted, expected) in [
            ("imap.example.org", true, Pass),
            ("smtp.example.org", true, Fail),
            ("imap.example.org", false, Fail),
        ] {
            let mut roots = rustls::RootCertStore::empty();
            if trusted {
                roots.add(pair.cert.der().clone()).unwrap();
            }
            let (cli, server) = duplex(16384);
            let respond = async {
                if let Ok(mut session) = accept.accept(server).await {
                    let _ = send(&mut session, "* OK ready\r\n").await;
                }
            };
            let (result, ()) = tokio::join!(secure(cli, name, roots, true), respond);
            let evidence = result.map(|(_, item)| item).unwrap_or_else(|e| e);
            assert_eq!(evidence.0, expected, "{evidence:?}");
            if expected == Pass {
                assert!(evidence.1.contains("expires"))
            }
        }
    }
    #[tokio::test]
    async fn one_attempt_no_message_commands_or_server_output() {
        for (imap, response, want) in [
            (true, "b OK logged in", Pass),
            (true, "b NO [AUTHENTICATIONFAILED] private", Fail),
            (true, "b NO [UNAVAILABLE] private", Unknown),
            (false, "235 ok", Pass),
            (false, "535 private", Fail),
            (false, "454 private", Unknown),
        ] {
            let (mut cli, mut server) = duplex(1024);
            let banner = if imap {
                "* OK ready\r\n* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na OK done\r\n+ \r\n"
            } else {
                "220 ready\r\n250-test\r\n250 AUTH PLAIN\r\n"
            };
            send(&mut server, &format!("{banner}{response}\r\n"))
                .await
                .unwrap();
            greeting(&mut cli, imap).await.unwrap();
            let (status, evidence) = authenticate(&mut cli, imap, "user", "test-secret")
                .await
                .unwrap_or_else(|e| e);
            assert_eq!(status, want);
            assert!(!evidence.contains("private") && !evidence.contains("test-secret"));
            drop(cli);
            let mut wire = String::new();
            server.read_to_string(&mut wire).await.unwrap();
            let prefix = if imap {
                "a CAPABILITY\r\nb AUTHENTICATE PLAIN\r\n"
            } else {
                "EHLO [127.0.0.1]\r\nAUTH PLAIN "
            };
            assert_eq!(
                wire,
                format!("{prefix}{}\r\n", STANDARD.encode(b"\0user\0test-secret"))
            );
        }
    }
    #[tokio::test]
    async fn timeout_and_unsupported_method_do_not_retry() {
        let (mut cli, mut server) = duplex(128);
        assert!(
            timeout(Duration::from_millis(10), greeting(&mut cli, true))
                .await
                .is_err()
        );
        send(&mut server, "250 AUTH OAUTHBEARER\r\n").await.unwrap();
        assert_eq!(
            authenticate(&mut cli, false, "user", "secret")
                .await
                .unwrap()
                .0,
            Skip
        );
        drop(cli);
        let mut wire = String::new();
        server.read_to_string(&mut wire).await.unwrap();
        assert_eq!(wire, "EHLO [127.0.0.1]\r\n");
    }
}
