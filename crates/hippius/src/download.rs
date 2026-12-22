//! Downloads a release asset of a first-party extension, for `hippius drive install`.
//!
//! The one place `hippius` reads from another host than the API origin, so it reads from as
//! few as it can: HTTPS only, to GitHub's release hosts only, every redirect checked against
//! the same list before it is followed, at most [`MAX_REDIRECTS`] of them, and at most the
//! caller's byte cap. Nothing is sent but the `GET`: no token, no account header.

use std::time::Duration;

use ureq::http::Uri;

use crate::client::proxy_from_env;
use crate::{Error, Failure, Result};

/// The hosts a release asset and its redirects may come from: the release page and the
/// storage GitHub redirects a download to (`sdk/mcp/lib/launcher.mjs` reads from the same).
pub const RELEASE_HOSTS: [&str; 3] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// The most redirects one download follows.
pub const MAX_REDIRECTS: usize = 5;

/// Where a download may go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allowed {
    /// HTTPS on the default port to one of [`RELEASE_HOSTS`].
    GitHub,
    /// Those, and the one origin given (`http://127.0.0.1:8080`), with its scheme and port:
    /// for a test server, which the `hippius` binary names only in a debug build.
    AlsoOrigin(String),
}

impl Allowed {
    /// Whether `uri` is a URL this allows.
    fn allows(&self, uri: &Uri) -> bool {
        let github = uri.scheme_str() == Some("https")
            && uri.port_u16().is_none_or(|port| port == 443)
            && uri.host().is_some_and(|host| RELEASE_HOSTS.contains(&host));
        github
            || matches!(self, Self::AlsoOrigin(origin) if origin_of(uri).as_deref() == Some(origin.as_str()))
    }
}

/// `scheme://authority` of `uri`.
fn origin_of(uri: &Uri) -> Option<String> {
    Some(format!("{}://{}", uri.scheme_str()?, uri.authority()?))
}

/// The bytes at `url`, at most `max` of them, following redirects that `allowed` allows.
///
/// # Errors
///
/// `usage` for a URL, or a redirect to one, that `allowed` refuses; `not_found` for a 404;
/// `timeout` when the download takes longer than `timeout`; `unavailable` when the connection
/// fails or the host answers 5xx or 429; `internal` for any other status, a redirect without
/// a usable `Location`, too many redirects, or a body longer than `max`.
pub fn fetch(url: &str, allowed: &Allowed, max: u64, timeout: Duration) -> Result<Vec<u8>> {
    let mut current = parse(url)?;
    for _ in 0..=MAX_REDIRECTS {
        if !allowed.allows(&current) {
            return Err(Error::usage(
                format!(
                    "`{current}` is not a GitHub release URL over HTTPS, the only place hippius \
                     downloads an extension from"
                ),
                format!("ask the user to report this at `{}`", crate::ISSUES_URL),
            ));
        }
        let proxy = if current.scheme_str() == Some("https") {
            proxy_from_env()?
        } else {
            None
        };
        crate::tls::install_default();
        let config = ureq::Agent::config_builder()
            .proxy(proxy)
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .https_only(matches!(allowed, Allowed::GitHub))
            .user_agent(concat!("hipc/", env!("CARGO_PKG_VERSION")))
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let mut response = agent
            .get(current.to_string())
            .call()
            .map_err(|error| failed(&current, &error))?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            current = location
                .and_then(|location| resolve(&current, &location))
                .ok_or_else(|| {
                    Error::internal(format!(
                        "`{current}` answered {status} with no redirect hippius can follow"
                    ))
                })?;
            continue;
        }
        return match status {
            200 => response
                .body_mut()
                .with_config()
                .limit(max)
                .read_to_vec()
                .map_err(|error| match error {
                    ureq::Error::BodyExceedsLimit(_) => Error::internal(format!(
                        "`{current}` is larger than {max} bytes, the most hippius downloads \
                         for it"
                    )),
                    other => failed(&current, &other),
                }),
            404 => Err(Error::new(
                Failure::NotFound,
                format!("`{current}` is not there (404)"),
            )),
            429 | 500..=599 => Err(Error::new(
                Failure::Unavailable,
                format!("`{current}` answered {status}"),
            )),
            _ => Err(Error::internal(format!("`{current}` answered {status}"))),
        };
    }
    Err(Error::internal(format!(
        "`{url}` redirected more than {MAX_REDIRECTS} times"
    )))
}

/// `text` as a URL with a scheme and a host.
fn parse(text: &str) -> Result<Uri> {
    text.parse::<Uri>()
        .ok()
        .filter(|uri| uri.scheme_str().is_some() && uri.host().is_some())
        .ok_or_else(|| {
            Error::usage(
                format!("`{text}` is not a URL hippius can download from"),
                format!("ask the user to report this at `{}`", crate::ISSUES_URL),
            )
        })
}

/// The URL a redirect from `base` to `location` names: `location` itself when it is
/// absolute, else its path on `base`'s origin.
fn resolve(base: &Uri, location: &str) -> Option<Uri> {
    if location.starts_with('/') && !location.starts_with("//") {
        return format!("{}{location}", origin_of(base)?).parse().ok();
    }
    location
        .parse::<Uri>()
        .ok()
        .filter(|uri| uri.scheme_str().is_some() && uri.host().is_some())
}

/// The error of a download of `url` that failed before an answer was read whole.
fn failed(url: &Uri, error: &ureq::Error) -> Error {
    match error {
        ureq::Error::Timeout(_) => Error::new(
            Failure::Timeout,
            format!("the download of `{url}` ran out of time"),
        ),
        _ => Error::new(
            Failure::Unavailable,
            format!("the download of `{url}` failed: {error}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(text: &str) -> Uri {
        text.parse().unwrap()
    }

    /// Only HTTPS to GitHub's release hosts on the default port, and the test origin exactly
    /// when one is given.
    #[test]
    fn only_the_release_hosts_are_allowed() {
        let github = Allowed::GitHub;
        for good in [
            "https://github.com/thenervelab/hippius-drive-sdk/releases/latest/download/SHA256SUMS",
            "https://objects.githubusercontent.com/x",
            "https://release-assets.githubusercontent.com:443/x",
        ] {
            assert!(github.allows(&uri(good)), "{good}");
        }
        for bad in [
            "http://github.com/x",
            "https://github.com:8443/x",
            "https://api.github.com/x",
            "https://github.com.evil.example/x",
            "https://evil.example/github.com",
            "http://127.0.0.1:8080/x",
        ] {
            assert!(!github.allows(&uri(bad)), "{bad}");
        }
        let test = Allowed::AlsoOrigin("http://127.0.0.1:8080".to_owned());
        assert!(test.allows(&uri("http://127.0.0.1:8080/a/b")));
        assert!(test.allows(&uri("https://github.com/x")));
        assert!(!test.allows(&uri("http://127.0.0.1:8081/a")));
        assert!(!test.allows(&uri("https://127.0.0.1:8080/a")));
    }

    /// A redirect to a path stays on the origin; an absolute one is taken as it is, and one
    /// without a scheme and host is none.
    #[test]
    fn a_redirect_resolves_against_the_origin() {
        let base = uri("https://github.com/o/r/releases/latest/download/x");
        assert_eq!(
            resolve(&base, "/o/r/releases/download/v1.0.0/x").map(|u| u.to_string()),
            Some("https://github.com/o/r/releases/download/v1.0.0/x".to_owned())
        );
        assert_eq!(
            resolve(&base, "https://objects.githubusercontent.com/y?sig=1").map(|u| u.to_string()),
            Some("https://objects.githubusercontent.com/y?sig=1".to_owned())
        );
        assert_eq!(resolve(&base, "//evil.example/x"), None);
        assert_eq!(resolve(&base, "relative/x"), None);
    }

    /// A URL that is not allowed is refused before anything is sent.
    #[test]
    fn a_url_off_the_list_is_refused_unsent() {
        let error = fetch(
            "http://github.com/x",
            &Allowed::GitHub,
            10,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(error.code(), crate::Code::Usage);
        let error = fetch("not a url", &Allowed::GitHub, 10, Duration::from_secs(1)).unwrap_err();
        assert_eq!(error.code(), crate::Code::Usage);
    }

    /// A server on a loopback port that answers each connection with the next of `answers`,
    /// as raw bytes, then closes it; `None` reads the request and answers nothing for a second.
    fn serve(answers: Vec<Option<&'static str>>) -> String {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for (answer, mut stream) in answers.into_iter().zip(listener.incoming().flatten()) {
                let mut request = [0_u8; 4096];
                drop(stream.read(&mut request));
                match answer {
                    Some(answer) => drop(stream.write_all(answer.as_bytes())),
                    None => std::thread::sleep(Duration::from_secs(1)),
                }
            }
        });
        origin
    }

    /// `fetch` of `/x` on a server that gives `answers`, allowed by its origin.
    fn fetch_from(answers: Vec<Option<&'static str>>, max: u64) -> Result<Vec<u8>> {
        let origin = serve(answers);
        let allowed = Allowed::AlsoOrigin(origin.clone());
        fetch(
            &format!("{origin}/x"),
            &allowed,
            max,
            Duration::from_millis(300),
        )
    }

    /// Each answer a download can get maps to its code: the body within its cap, a redirect
    /// with nowhere to go, a body over the cap or cut short, 404, 429 and 5xx, another status,
    /// endless redirects, no answer in time, and no server at all.
    #[test]
    fn each_answer_maps_to_its_code() {
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
        assert_eq!(fetch_from(vec![Some(ok)], 10).unwrap(), b"hi");
        let code = |answers: Vec<Option<&'static str>>, max: u64| {
            fetch_from(answers, max).unwrap_err().code()
        };
        let nowhere = "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        assert_eq!(code(vec![Some(nowhere)], 10), crate::Code::Internal);
        assert_eq!(code(vec![Some(ok)], 1), crate::Code::Internal);
        let short = "HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\nhi";
        assert_eq!(code(vec![Some(short)], 100), crate::Code::Unavailable);
        for (answer, expected) in [
            (
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                crate::Code::NotFound,
            ),
            (
                "HTTP/1.1 429 Too Many\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                crate::Code::Unavailable,
            ),
            (
                "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                crate::Code::Unavailable,
            ),
            (
                "HTTP/1.1 418 Teapot\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                crate::Code::Internal,
            ),
        ] {
            assert_eq!(code(vec![Some(answer)], 10), expected, "{answer}");
        }
        let again = "HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\
                     Connection: close\r\n\r\n";
        let error = fetch_from(vec![Some(again); MAX_REDIRECTS + 1], 10).unwrap_err();
        assert!(
            error.to_string().contains("redirected more than"),
            "{error}"
        );
        assert_eq!(code(vec![None], 10), crate::Code::Timeout);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let allowed = Allowed::AlsoOrigin(origin.clone());
        let error = fetch(&format!("{origin}/x"), &allowed, 10, Duration::from_secs(1));
        assert_eq!(error.unwrap_err().code(), crate::Code::Unavailable);
        // Over HTTPS, as to GitHub: the proxy settings are read, and nothing listens.
        let https = origin.replacen("http:", "https:", 1);
        let allowed = Allowed::AlsoOrigin(https.clone());
        let error = fetch(&format!("{https}/x"), &allowed, 10, Duration::from_secs(1));
        assert_eq!(error.unwrap_err().code(), crate::Code::Unavailable);
    }
}
