use rustls::crypto::aws_lc_rs::kx_group;
use rustls::{NamedGroup, RootCertStore};
use serde_json::json;
use ureq::unversioned::resolver::ResolvedSocketAddrs;

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;

use super::*;
use crate::tls::tests::LoopbackServer;

fn settings(api_url: &str, account: Selection) -> Settings {
    Settings {
        profile: "default".into(),
        api_url: api_url.into(),
        api_url_source: Source::Flag("--api-url"),
        credential: Credential::Stored(
            crate::config::Token::new("t0k3n", &Source::Argument).unwrap(),
        ),
        token_metadata: crate::config::TokenMetadata::default(),
        account,
        project: None,
        billing: None,
    }
}

fn client(account: Selection) -> Client {
    Client::new(
        &settings("https://api.hippius.com", account),
        Duration::from_secs(5),
    )
    .unwrap()
}

fn no_token() -> Credential {
    Credential::None {
        profile: "default".into(),
        path: "/home/u/.hippius/config.toml".into(),
    }
}

fn member() -> Selection {
    Selection::parse("acct_0123456789abcdef0123", &Source::Argument).unwrap()
}

#[test]
fn a_client_requiring_a_token_refuses_to_send_without_one() {
    let without = |credential: Credential| {
        let mut settings = settings("http://127.0.0.1:9", Selection::Own);
        settings.credential = credential;
        Client::new(&settings, Duration::from_secs(5)).unwrap()
    };
    // Not required: the check passes, and the request would go out without a token.
    assert!(without(no_token()).check_token().is_ok());
    for credential in [
        no_token(),
        Credential::Withheld {
            stored_for: "https://api.hippius.com".into(),
        },
    ] {
        let client = without(credential).requiring_token();
        let error = client.send(&Request::get("/accounts/")).unwrap_err();
        assert_eq!(error.code(), Code::Auth);
        assert!(error.http_status().is_none(), "nothing was sent");
    }
}

/// A client for a public route drops whatever token it was built with: a token withheld from
/// this origin is no refusal, and a usable one is not sent. The selection stays.
#[test]
fn a_client_sending_no_token_drops_the_token_and_keeps_the_selection() {
    let with = |credential: Credential| {
        let mut settings = settings("http://127.0.0.1:9", member());
        settings.credential = credential;
        Client::new(&settings, Duration::from_secs(5))
            .unwrap()
            .sending_no_token()
    };
    let withheld = with(Credential::VariableWithheld {
        bound_to: "https://api.hippius.com".into(),
    });
    assert!(withheld.check_token().is_ok());
    // Even after `requiring_token` was asked for first, the public client needs none.
    let stored = Client::new(
        &settings("http://127.0.0.1:9", member()),
        Duration::from_secs(5),
    )
    .unwrap()
    .requiring_token()
    .sending_no_token();
    assert!(stored.check_token().is_ok());
    assert!(stored.credential.token().is_none());
    assert!(matches!(stored.account, Selection::Member(_)));
}

#[test]
fn no_token_names_the_profile_and_file_and_who_signs_in() {
    let mut settings = settings("https://api.hippius.com", Selection::Own);
    settings.credential = no_token();
    let error = Client::new(&settings, Duration::from_secs(5))
        .unwrap()
        .requiring_token()
        .check_token()
        .unwrap_err();
    assert_eq!(error.code(), Code::Auth);
    // `no_token` names a file that does not exist.
    assert_eq!(
        error.message(),
        "no API token is configured for `https://api.hippius.com`: the config file \
         `/home/u/.hippius/config.toml` does not exist"
    );
    let hint = error.hint().unwrap();
    assert_eq!(hint, no_token_hint("default"));
    assert!(hint.starts_with("ask the user to run `hippius auth login` in their own terminal"));
    assert!(hint.ends_with("which signs in through their browser"));
    assert!(!hint.contains("access"), "{hint}");
    // Another profile is named, so the login stores the token where the run looks.
    assert!(
        no_token_hint("work")
            .starts_with("ask the user to run `hippius auth login --profile work` in their own")
    );
}

#[test]
fn identity_is_the_canonical_origin_and_a_token_fingerprint() {
    let identity = |url: &str, token: Option<&str>| {
        let mut settings = settings(url, Selection::Own);
        settings.credential = token.map_or_else(no_token, |t| {
            Credential::Stored(crate::config::Token::new(t, &Source::Argument).unwrap())
        });
        Client::new(&settings, Duration::from_secs(5))
            .unwrap()
            .identity()
    };
    let canonical = identity("https://api.hippius.com", Some("t0k3n"));
    assert_eq!(
        identity("HTTPS://API.hippius.com:443", Some("t0k3n")),
        canonical
    );
    assert!(
        canonical.starts_with("https://api.hippius.com "),
        "{canonical}"
    );
    assert!(!canonical.contains("t0k3n"), "{canonical}");
    assert_ne!(
        identity("https://api.hippius.com", Some("t0k3m")),
        canonical
    );
    assert_ne!(identity("https://api.hippius.com", None), canonical);
    assert_ne!(identity("https://other.example", Some("t0k3n")), canonical);
    assert_eq!(
        identity("https://api.hippius.com:0443", Some("t0k3n")),
        canonical
    );
    // The whole token, not its last four characters.
    assert_ne!(
        identity("https://api.hippius.com", Some("aaaaaaaaaaaa0123")),
        identity("https://api.hippius.com", Some("bbbbbbbbbbbb0123"))
    );
}

/// The longest URL the HTTP library builds goes through; one byte more is refused. The
/// query a request adds counts, percent-encoded.
#[test]
fn a_url_is_refused_one_byte_past_what_the_http_library_builds() {
    let client = client(Selection::Own);
    let prefix = "https://api.hippius.com/api/x/?q=";
    let at_limit = Request::get(format!(
        "/x/?q={}",
        "a".repeat(MAX_URL_BYTES - prefix.len())
    ));
    assert_eq!(client.url(&at_limit).unwrap().len(), MAX_URL_BYTES);
    ureq::http::Uri::try_from(client.url(&at_limit).unwrap()).expect("the library builds it");
    let over = Request::get(format!(
        "/x/?q={}",
        "a".repeat(MAX_URL_BYTES - prefix.len() + 1)
    ));
    assert_eq!(client.url(&over).unwrap_err().code(), Code::Usage);
    let encoded = Request::get("/x/").query("q", &" ".repeat(MAX_URL_BYTES / 3));
    assert_eq!(client.url(&encoded).unwrap_err().code(), Code::Usage);
}

#[test]
fn debug_of_a_request_hides_query_values_and_the_body() {
    let request = Request::new(Method::Post, "/x/?key=s3cr3t")
        .query("token", "s3cr3t")
        .json(&serde_json::json!({"secret": "s3cr3t"}));
    let debug = format!("{request:?}");
    assert!(!debug.contains("s3cr3t"), "{debug}");
    assert!(debug.contains("query_params: 1"), "{debug}");
}

/// A connection that takes every byte, records how many it was asked to send, and
/// answers nothing.
#[derive(Debug)]
struct Sink(ureq::unversioned::transport::LazyBuffers, Arc<AtomicUsize>);

impl ureq::unversioned::transport::Transport for Sink {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.0
    }

    fn transmit_output(
        &mut self,
        amount: usize,
        _: NextTimeout,
    ) -> std::result::Result<(), ureq::Error> {
        self.1.fetch_add(amount, Ordering::Relaxed);
        Ok(())
    }

    fn await_input(&mut self, _: NextTimeout) -> std::result::Result<bool, ureq::Error> {
        Ok(false)
    }

    fn is_open(&mut self) -> bool {
        true
    }
}

#[test]
fn a_marked_connection_records_the_first_request_byte_and_forwards_the_rest() {
    use ureq::unversioned::transport::Transport as _;

    let written = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicUsize::new(0));
    let sink: Box<dyn ureq::unversioned::transport::Transport> = Box::new(Sink(
        ureq::unversioned::transport::LazyBuffers::new(16, 16),
        Arc::clone(&sent),
    ));
    let mut marked = MarkedTransport {
        inner: sink,
        written: Arc::clone(&written),
    };
    let timeout = || NextTimeout {
        after: std::time::Duration::from_secs(1).into(),
        reason: ureq::Timeout::Global,
        ..NextTimeout::default()
    };
    // Reading and checking the connection is not writing a request.
    assert!(!marked.await_input(timeout()).unwrap());
    assert!(marked.is_open());
    assert!(!marked.is_tls());
    // The sink's own 16-byte output buffer, not a copy.
    assert_eq!(marked.buffers().output().len(), 16);
    assert!(!written.load(Ordering::Relaxed));
    marked.transmit_output(7, timeout()).unwrap();
    assert!(written.load(Ordering::Relaxed));
    assert_eq!(
        sent.load(Ordering::Relaxed),
        7,
        "the amount reaches the connection"
    );
}

/// A 2xx the command refuses on its content carries what a server error carries: the
/// status, the request id, and the body as `details`. A write is `partial`, a read
/// `none`; a body that is not JSON, or is empty, adds no `details`.
#[test]
fn a_refused_2xx_carries_its_status_request_id_and_body() {
    let answer = |write: bool, body: &[u8]| Response {
        status: 200,
        body: body.to_vec(),
        write,
        action: "rename the peer `12` to `build`".to_owned(),
        request_id: Some("rid".into()),
        date: None,
        token_spellings: Vec::new(),
    };
    let json = answer(true, br#"{"id":"12"}"#)
        .refused("the answer has no `name`")
        .to_json();
    assert_eq!(json["error"]["code"], "internal");
    assert_eq!(
        json["error"]["message"],
        "cannot rename the peer `12` to `build`: the answer has no `name`"
    );
    assert_eq!(json["error"]["http_status"], 200);
    assert_eq!(json["error"]["request_id"], "rid");
    assert_eq!(json["error"]["side_effects"], "partial");
    assert_eq!(json["error"]["retryable"], false);
    assert_eq!(json["error"]["details"], json!({"id": "12"}));
    for body in [b"nope".as_slice(), b""] {
        let json = answer(false, body).refused("why").to_json();
        assert_eq!(json["error"]["side_effects"], "none");
        assert_eq!(json["error"]["http_status"], 200);
        assert_eq!(json["error"]["details"], Value::Null, "{json}");
    }
}

#[test]
fn a_2xx_body_failure_is_maybe_sent_whatever_the_error_says() {
    // On its own, a TLS error is "refused" and an unreachable network is "not sent".
    let tls = || ureq::Error::Io(std::io::Error::other(rustls::Error::DecryptError));
    let unreachable =
        || ureq::Error::Io(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable));
    assert!(matches!(
        how_far(&tls(), Progress::Unwritten),
        Transport::Refused
    ));
    assert!(matches!(
        how_far(&unreachable(), Progress::Unwritten),
        Transport::NotSent
    ));
    // Once a byte went out, neither says the server did not act.
    for error in [tls(), unreachable()] {
        assert!(matches!(
            how_far(&error, Progress::Written),
            Transport::MaybeSent
        ));
    }
    for error in [tls(), unreachable()] {
        let lost = transport_error_as(&error, Transport::MaybeSent, false, &attempt());
        assert!(lost.answer_was_lost(), "{lost}");
        let json = transport_error_as(&error, Transport::MaybeSent, true, &attempt()).to_json();
        assert_eq!(json["error"]["side_effects"], "partial", "{error}");
        assert_eq!(json["error"]["retryable"], false, "{error}");
    }
}

#[test]
fn follow_compares_origins_and_refuses_unusable_links() {
    let page = "https://api.hippius.com/api/k/";
    for next in [
        "https://api.hippius.com:443/api/k/?page=2",
        "HTTPS://API.hippius.com/api/k/?page=2",
        "/api/k/?page=2",
    ] {
        assert!(follow(page, next).is_ok(), "{next}");
    }
    // The API's own `http://` links are followed on the page's https origin.
    for next in [
        "http://api.hippius.com/api/k/?page=2",
        "http://API.hippius.com:80/api/k/?page=2",
    ] {
        assert_eq!(
            follow(page, next).unwrap().target,
            "https://api.hippius.com/api/k/?page=2",
            "{next}"
        );
    }
    for next in [
        "https://api.hippius.com/api/k/?page=2 ",
        "/api/k/?page=2\n",
        "https://evil.example/api/k/",
        "http://evil.example/api/k/",
        "http://api.hippius.com:8080/api/k/",
        "http://api.hippius.com:443/api/k/",
        "http://api.hippius.com.evil.example/api/k/",
        "http://api.hippius.com./api/k/",
        "http://api.hippius.com@evil.example/api/k/",
        "http://u@api.hippius.com/api/k/",
        "http://api.hippius.com\\@evil.example/",
    ] {
        assert_eq!(
            follow(page, next).unwrap_err().code(),
            Code::Internal,
            "{next:?}"
        );
    }
    for (next, quoted) in [
        ("?page=2", "`?page=<redacted>`"),
        ("api/k/?page=2", "`api/k/?page=<redacted>`"),
        ("", "``"),
        ("?r=https://x", "`?r=<redacted>`"),
    ] {
        let error = follow(page, next).unwrap_err();
        assert_eq!(error.code(), Code::Internal, "{next:?}");
        assert_eq!(
            error.to_string(),
            format!("the API's `next` link {quoted} is neither a URL nor a path"),
        );
    }
    // Never the other way: an http page does not move onto https, or anywhere else.
    assert_eq!(
        follow("http://127.0.0.1:9/api/k/", "https://127.0.0.1:9/api/k/")
            .unwrap_err()
            .code(),
        Code::Internal
    );
    // A page URL with the default port spelled out is the same origin.
    assert_eq!(
        follow(
            "https://api.hippius.com:443/api/k/",
            "http://api.hippius.com/api/k/?page=2"
        )
        .unwrap()
        .target,
        "https://api.hippius.com/api/k/?page=2"
    );
}

/// A request built from a route keeps its target as `hippius api` takes it, so a hint names
/// the route as a caller types it, and goes to the route's whole path.
#[test]
fn a_route_request_goes_to_its_path_and_names_it_without_the_base() {
    let request = Request::to(&crate::routes::account::MEMBER_DELETE, [&7]);
    assert_eq!(request.method(), Method::Delete);
    assert_eq!(request.target(), "/accounts/members/7/");
    assert_eq!(
        client(Selection::Own).url(&request).unwrap(),
        "https://api.hippius.com/api/accounts/members/7/"
    );
    assert!(under_api_base("/api/x/"));
    assert!(!under_api_base("/apix/") && !under_api_base("/x/api/"));
}

/// A request built from a route takes what its row says of it: a read whose row provisions
/// is a write, as `hippius api` treats the same path, and its paging.
#[test]
fn a_route_request_takes_access_and_paging_from_its_row() {
    use crate::routes::{compute, network};
    let me = Request::to(&network::ME, []);
    assert!(!me.is_read());
    assert_eq!(me.access(), Access::Write);
    let keys = Request::to(&compute::SSH_KEYS, []);
    assert!(keys.is_read());
    assert_eq!(keys.paging(), Some(Paging::Numbered));
}

#[test]
fn paths_join_under_api_once_and_queries_are_encoded() {
    let c = client(Selection::Own);
    assert_eq!(
        c.url(&Request::get("/accounts/")).unwrap(),
        "https://api.hippius.com/api/accounts/"
    );
    assert_eq!(
        c.url(&Request::get("/api/accounts/")).unwrap(),
        "https://api.hippius.com/api/accounts/"
    );
    assert_eq!(
        c.url(&Request::get("/registry/namespaces/check/").query("name", "a b&c/é"))
            .unwrap(),
        "https://api.hippius.com/api/registry/namespaces/check/?name=a%20b%26c%2F%C3%A9"
    );
    assert_eq!(
        c.url(&Request::get("/x/?page=2").query("page_size", "5"))
            .unwrap(),
        "https://api.hippius.com/api/x/?page=2&page_size=5"
    );
    assert_eq!(
        c.url(&Request::get("https://API.hippius.com/api/accounts/"))
            .unwrap(),
        "https://api.hippius.com/api/accounts/"
    );
    // A query right after the origin is read as the path `/`, which is not under `/api/`.
    for bad in [
        "accounts/",
        "ftp://x/y",
        "https:///x",
        "nope://",
        "https://api.hippius.com?x",
    ] {
        assert_eq!(
            c.url(&Request::get(bad)).unwrap_err().code(),
            Code::Usage,
            "{bad}"
        );
    }
}

/// The account token route is never sent, on any method: the refusal comes before the
/// secret check, so `hippius api` names it rather than ask for a `--reveal` that leads to it.
#[test]
fn the_account_token_route_is_refused_before_the_secret_check() {
    let c = client(Selection::Own);
    for method in [
        Method::Get,
        Method::Head,
        Method::Post,
        Method::Put,
        Method::Patch,
        Method::Delete,
    ] {
        let why = if matches!(method, Method::Get | Method::Head) {
            "its answer is the account's API token"
        } else {
            "the route hands out the account's API token"
        };
        for path in [
            "/auth/token/",
            "/auth/token",
            "/api/auth/token",
            "/auth/token.json",
            "/api/auth/token/?x=1",
        ] {
            let request = Request::new(method, path);
            let error = c.returns_secret(&request).unwrap_err();
            assert_eq!(error.code(), Code::Usage, "{method} {path}");
            assert_eq!(
                error.message(),
                format!("`hippius api` does not send `{method} /api/auth/token/`: {why}"),
                "{method} {path}"
            );
            assert_eq!(
                error.hint(),
                Some(
                    "create a token in the console settings at \
                     `https://console.hippius.com/dashboard/settings`"
                ),
                "{method} {path}"
            );
            assert_eq!(c.route_flags(&request).unwrap_err().code(), Code::Usage);
        }
    }
}

/// A full URL off the configured origin is refused before the account rules, a
/// look-alike host and another port included, and every public check of the request
/// refuses it the same way; the configured origin in another spelling is that origin.
#[test]
fn a_full_url_on_another_origin_is_refused() {
    let c = client(member());
    for url in [
        "https://evil.example/api/compute/vms/",
        "https://api.hippius.com.evil.example/api/compute/vms/",
        "https://api.hippius.com:8443/api/compute/vms/",
        "http://api.hippius.com/api/compute/vms/",
        "http://127.0.0.1:9/api/compute/vms/",
        "https://user@api.hippius.com/api/compute/vms/",
    ] {
        let request = Request::get(url);
        let error = c.resolve(&request).unwrap_err();
        assert_eq!(error.code(), Code::Usage, "{url}");
        assert_eq!(
            error.hint(),
            Some("pass a path such as `/compute/vms/`, or use curl for another host")
        );
        for refused in [
            c.returns_secret(&request).map(|_| ()),
            c.provisions(&request).map(|_| ()),
            c.is_permanent(&request).map(|_| ()),
            c.route_flags(&request).map(|_| ()),
            c.route_of(&request).map(|_| ()),
            c.send(&request).map(|_| ()),
        ] {
            assert_eq!(refused.unwrap_err().code(), Code::Usage, "{url}");
        }
    }
    let error = c
        .resolve(&Request::get("https://evil.example/x/?key=s3cr3t"))
        .unwrap_err();
    assert_eq!(
        error.message(),
        "the URL is not on the API origin `https://api.hippius.com`: `hippius` sends only \
         there; it is not repeated here, in case it is a secret"
    );
    // A short one is quoted.
    let error = c.resolve(&Request::get("https://e.co/")).unwrap_err();
    assert_eq!(
        error.message(),
        "`https://e.co/` is not on the API origin `https://api.hippius.com`: `hippius` sends only \
         there"
    );
    for url in [
        "https://api.hippius.com/api/compute/vms/",
        "HTTPS://API.hippius.com:443/api/compute/vms/",
    ] {
        let resolved = c.resolve(&Request::get(url)).unwrap();
        assert_eq!(
            resolved.account_header.as_deref(),
            Some("acct_0123456789abcdef0123"),
            "{url}"
        );
    }
}

/// A full URL on the API origin whose path is not under `/api/` is refused (#115): no route
/// table classifies it, so the agent proxy, the token route, or a secret-issuing write
/// would otherwise go out without `--reveal` or a route rule. The origin root, `/api` with
/// no `/` after it, a look-alike prefix, another letter case, an encoded or `..` path, and
/// the origin in another spelling are all refused, by every public check of the request.
#[test]
fn issue_115_a_full_url_on_the_api_origin_outside_api_is_refused() {
    let c = client(member());
    for url in [
        "https://api.hippius.com/agentcore/instances/vm-1/agent/x",
        "https://api.hippius.com/agentcore/instances/vm-1/agent/",
        "https://api.hippius.com/auth/token/",
        "https://api.hippius.com/registry/provision/",
        "https://api.hippius.com/compute/vms/",
        "https://api.hippius.com",
        "https://api.hippius.com/",
        "https://api.hippius.com?x=1",
        "https://api.hippius.com/?x=1",
        "https://api.hippius.com/api",
        "https://api.hippius.com/api?x=1",
        "https://api.hippius.com/apifoo/compute/vms/",
        "https://api.hippius.com/api-v2/compute/vms/",
        "https://api.hippius.com/API/agentcore/instances/vm-1/agent/x",
        "https://api.hippius.com/%61pi/agentcore/instances/vm-1/agent/x",
        "https://api.hippius.com/x/../api/compute/vms/",
        "https://api.hippius.com/./api/compute/vms/",
        "https://api.hippius.com//api/compute/vms/",
        "HTTPS://API.HIPPIUS.COM:443/agentcore/instances/vm-1/agent/x",
        "https://api.hippius.com:443/auth/token/",
        "https://api.hippius.com/api#/agentcore/instances/vm-1/agent/x",
        "https://api.hippius.com/api;x/agentcore/instances/vm-1/agent/x",
        "https://api.hippius.com/api\\agentcore/instances/vm-1/agent/x",
    ] {
        for method in [Method::Get, Method::Head, Method::Post, Method::Delete] {
            let request = Request::new(method, url);
            let error = c.resolve(&request).unwrap_err();
            assert_eq!(error.code(), Code::Usage, "{method} {url}");
            assert_eq!(
                error.hint(),
                Some(
                    "start the URL's path with `/api/`, or pass the path alone, such as \
                     `/compute/vms/`, which `hippius` sends under `/api`"
                ),
                "{method} {url}"
            );
            for refused in [
                c.returns_secret(&request).map(|_| ()),
                c.provisions(&request).map(|_| ()),
                c.is_permanent(&request).map(|_| ()),
                c.route_flags(&request).map(|_| ()),
                c.route_of(&request).map(|_| ()),
                c.url(&request).map(|_| ()),
                c.describe(&request).map(|_| ()),
                c.send(&request).map(|_| ()),
            ] {
                assert_eq!(refused.unwrap_err().code(), Code::Usage, "{method} {url}");
            }
        }
    }
}

/// The messages of #115's refusals, and what stays as it was beside them: another origin's
/// refusal, and a full URL under `/api/`.
#[test]
fn issue_115_the_refusal_names_the_target_and_leaves_api_urls_alone() {
    let c = client(member());
    // The message names the target without repeating it: a URL is 20 characters or more,
    // which may be a secret pasted in the wrong place (tenet 9).
    let error = c
        .resolve(&Request::get(
            "https://api.hippius.com/agentcore/?key=s3cr3t",
        ))
        .unwrap_err();
    assert_eq!(
        error.message(),
        "the URL is not under `/api/`, where every API route is; it is not repeated here, in \
         case it is a secret"
    );
    // A `#` before the path is named, not read as the origin refusing itself.
    let error = c
        .resolve(&Request::get(
            "https://api.hippius.com#/api/agentcore/instances/vm-1/agent/x",
        ))
        .unwrap_err();
    assert_eq!(error.code(), Code::Usage);
    assert_eq!(
        error.message(),
        "the URL has a fragment (`#...`) before its path; it is not repeated here, in case it \
         is a secret"
    );
    // Every other refusal of the target describes one of 20 characters or more, too
    // (tenet 9, hippius-cli#167), and still quotes a short one.
    let not_repeated = "; it is not repeated here, in case it is a secret";
    for (target, start) in [
        (
            "ftp://example.com/long/path/",
            "the URL is not an `http` or `https` URL",
        ),
        ("https:///api/compute/vms/long/", "the URL has no host"),
        (
            "/compute/vms/../secret-long-path/",
            "the path has an empty, `.`, or `..` segment",
        ),
    ] {
        let message = c
            .resolve(&Request::get(target))
            .unwrap_err()
            .message()
            .to_owned();
        assert!(message.starts_with(start), "{message}");
        assert!(message.ends_with(not_repeated), "{message}");
        assert!(!message.contains(target), "{message}");
    }
    let message = c
        .resolve(&Request::get("ftp://e.co/"))
        .unwrap_err()
        .message()
        .to_owned();
    assert_eq!(message, "`ftp://e.co/` is not an `http` or `https` URL");
    // A target without `://` never reaches `split_url` from a request, but a page URL may.
    assert_eq!(
        split_url("no-scheme-at-all-in-this-long-url")
            .unwrap_err()
            .message(),
        "the URL is not a URL; it is not repeated here, in case it is a secret"
    );
    assert_eq!(
        split_url("e.co").unwrap_err().message(),
        "`e.co` is not a URL"
    );
    // Another origin keeps its own refusal, whatever its path.
    let error = c
        .resolve(&Request::get("https://evil.example/agentcore/"))
        .unwrap_err();
    assert!(
        error.message().contains("is not on the API origin"),
        "{}",
        error.message()
    );
    // Under `/api/`, the full URL is classified as its path target is, the agent proxy
    // included, in any spelling of the origin, with a query, and at the API root.
    for url in [
        "https://api.hippius.com/api/agentcore/instances/vm-1/agent/x",
        "HTTPS://API.HIPPIUS.COM:443/api/agentcore/instances/vm-1/agent/x",
        "https://api.hippius.com/api/agentcore/instances/vm-1/agent/x?a=1",
    ] {
        assert!(
            c.returns_secret(&Request::new(Method::Post, url)).unwrap(),
            "{url}"
        );
    }
    let own = client(Selection::Own);
    assert_eq!(
        own.url(&Request::get("https://api.hippius.com/api/"))
            .unwrap(),
        "https://api.hippius.com/api/"
    );
    assert_eq!(
        own.url(&Request::get("https://api.hippius.com/api/?a=1"))
            .unwrap(),
        "https://api.hippius.com/api/?a=1"
    );
}

/// A request through the Agent Core agent proxy issues a secret however its target is
/// written (#100), and a path the server could route to the agent although it reads as
/// another route is refused before the check: a `.` or `..` segment, an empty segment, a
/// percent-encoded `/` or `.`, a `;`, a backslash, or a fragment.
#[test]
fn a_request_through_the_agent_proxy_issues_a_secret_however_it_is_written() {
    let c = client(member());
    for target in [
        "/agentcore/instances/vm-1/agent/v1/files",
        "/agentcore/instances/vm-1/agent/",
        "/api/agentcore/instances/vm-1/agent/v1/files/",
        "/agentcore/instances/vm-1/agent/v1/files/?path=/etc",
        "https://api.hippius.com/api/agentcore/instances/vm-1/agent/v1/files/",
        "/AgentCore/Instances/vm-1/Agent/V1/",
        "/v2/agentcore/instances/vm-1/agent/x.json",
    ] {
        for method in [
            Method::Get,
            Method::Post,
            Method::Put,
            Method::Patch,
            Method::Delete,
        ] {
            let request = Request::new(method, target);
            assert!(c.returns_secret(&request).unwrap(), "{method} {target}");
        }
        let head = Request::new(Method::Head, target);
        assert!(!c.returns_secret(&head).unwrap(), "{target}");
    }
    for target in [
        "/agentcore/instances/vm-1/x/../agent/v1/",
        "/agentcore/instances/vm-1/agent/../agent-sockets/",
        "/agentcore/instances/vm-1/./agent/v1/",
        "/agentcore/instances/vm-1//agent/v1/",
        "/agentcore/instances/vm-1/agent%2Fv1/",
        "/agentcore/instances/vm-1%2Fagent/v1/",
        "/agentcore/instances/vm-1/%2e%2e/agent/v1/",
        "/agentcore/instances/vm-1/agent%2fv1/",
        "/agentcore/instances/vm-1/agent;x/v1/",
        "/agentcore/instances/vm-1\\agent/v1/",
        "/agentcore/instances/vm-1/#/../agent/v1/",
    ] {
        for method in [Method::Get, Method::Head, Method::Post, Method::Delete] {
            let error = c.returns_secret(&Request::new(method, target)).unwrap_err();
            assert_eq!(error.code(), Code::Usage, "{method} {target}");
        }
    }
}

/// The answer comes before the account rules, so `--reveal` can be checked first: a
/// membership on a route that cannot act in another account still gets an answer.
#[test]
fn whether_a_route_issues_a_secret_ignores_the_selected_account() {
    let c = client(member());
    let post = |target: &str| Request::new(Method::Post, target);
    let provision = post("/registry/provision/");
    assert_eq!(
        c.account_header(&provision).unwrap_err().code(),
        Code::AccountScopeUnsupported
    );
    assert!(c.returns_secret(&provision).unwrap());
    assert!(
        !c.returns_secret(&Request::get("/registry/provision/"))
            .unwrap()
    );
    assert!(
        c.returns_secret(&post("https://api.hippius.com/api/registry/provision/?a=1"))
            .unwrap()
    );
    assert!(
        c.returns_secret(&post("https://evil.example/api/registry/provision/"))
            .is_err()
    );
    assert!(c.returns_secret(&post("registry/provision/")).is_err());
}

/// Whether a read provisions depends on the method and the target alone, as the secret
/// answer does: a client in a project and a billing account, which the route refuses
/// once the request is marked a write, still gets the answer; a full URL on the API
/// origin counts, and a foreign origin or a bad target is the same refusal `send` makes.
#[test]
fn whether_a_read_provisions_ignores_the_selection() {
    let c = selecting(member());
    let summary = Request::get("/network/me/");
    assert!(c.provisions(&summary).unwrap());
    let marked = summary.provisions();
    assert_eq!(
        c.url(&marked).unwrap_err().code(),
        Code::BillingScopeUnsupported
    );
    assert!(c.provisions(&marked).unwrap());
    assert!(
        c.provisions(&Request::new(Method::Head, "/network/me"))
            .unwrap()
    );
    assert!(
        !c.provisions(&Request::new(Method::Post, "/network/me/"))
            .unwrap()
    );
    assert!(!c.provisions(&Request::get("/network/peers/")).unwrap());
    assert!(
        c.provisions(&Request::get("https://api.hippius.com/api/network/me/?a=1"))
            .unwrap()
    );
    assert!(
        c.provisions(&Request::get("https://evil.example/api/network/me/"))
            .is_err()
    );
    assert!(c.provisions(&Request::get("network/me/")).is_err());
}

/// The route flag, like the secret check, comes before the account rules, ignores the
/// query, and refuses another origin.
#[test]
fn the_route_flag_ignores_the_account_and_the_query() {
    let c = client(member());
    let put = |target: &str| Request::new(Method::Put, target);
    let storage = put("/v1/operator/nodes/n1/storage/");
    assert_eq!(
        c.account_header(&storage).unwrap_err().code(),
        Code::AccountScopeUnsupported
    );
    let names = |request: &Request| flag_names(&c, request);
    assert_eq!(names(&storage), ["--remove-others"]);
    assert_eq!(
        names(&put(
            "https://api.hippius.com/api/v1/operator/nodes/n1/storage/?force=1"
        )),
        ["--remove-others"]
    );
    assert_eq!(
        names(&Request::new(Method::Post, "/network/isolation/?a=1")),
        ["--change-isolation"]
    );
    let foreign = put("https://evil.example/api/v1/operator/nodes/n1/storage/");
    assert_eq!(c.route_flags(&foreign).unwrap_err().code(), Code::Usage);
    assert_eq!(names(&Request::get("/network/isolation/")), NONE);
    // A Hub delete needs `--yes` alone.
    let repository = Request::new(Method::Delete, "/registry/repositories/app/");
    assert_eq!(names(&repository), NONE);
    assert!(
        c.route_flags(&put("v1/operator/nodes/n1/storage/"))
            .is_err()
    );
}

/// A route table's value is its first row that names the request, slashless and suffixed
/// forms included; a target the client refuses is an error.
#[test]
fn a_route_value_is_the_first_row_that_names_the_request() {
    let c = client(member());
    let table = [
        (Method::Delete, "/api/compute/vms/{id}/", "vm"),
        (Method::Delete, "/api/registry/subscriptions/{n}/", "plan"),
        (Method::Delete, "/api/registry/subscriptions/{id}/", "later"),
    ];
    let value = |method: Method, target: &str| {
        c.route_value(&Request::new(method, target), &table)
            .unwrap()
            .copied()
    };
    assert_eq!(value(Method::Delete, "/compute/vms/vm-1/"), Some("vm"));
    // In any letter case, as a front end that folds it would deliver it.
    assert_eq!(value(Method::Delete, "/Compute/VMS/vm-1/"), Some("vm"));
    assert_eq!(value(Method::Delete, "/compute/vms/vm-1"), Some("vm"));
    assert_eq!(
        value(Method::Delete, "/registry/subscriptions/7.json"),
        Some("plan")
    );
    assert_eq!(
        value(Method::Delete, "/registry/subscriptions/x/"),
        Some("later")
    );
    assert_eq!(value(Method::Get, "/compute/vms/vm-1/"), None);
    assert_eq!(value(Method::Delete, "/compute/vms/"), None);
    assert!(
        c.route_value(&Request::new(Method::Delete, "compute/vms/1/"), &table)
            .is_err()
    );
}

/// A Hub delete is permanent on the API origin, its query ignored; another origin, and
/// any target the client refuses, is an error.
#[test]
fn a_hub_delete_is_permanent_on_the_api_origin_only() {
    let c = client(member());
    let delete = |target: &str| Request::new(Method::Delete, target);
    assert!(
        c.is_permanent(&delete("/registry/repositories/team/app/"))
            .unwrap()
    );
    assert!(
        c.is_permanent(&delete(
            "https://api.hippius.com/api/registry/repositories/app/artifacts/v1/?a=1"
        ))
        .unwrap()
    );
    assert!(
        c.is_permanent(&delete(
            "https://evil.example/api/registry/repositories/app/"
        ))
        .is_err()
    );
    assert!(
        !c.is_permanent(&Request::get("/registry/repositories/app/"))
            .unwrap()
    );
    assert!(
        c.is_permanent(&delete("registry/repositories/app/"))
            .is_err()
    );
}

/// No route flag.
const NONE: [&str; 0] = [];

/// The flags `request` needs, as the caller types them.
fn flag_names(c: &Client, request: &Request) -> Vec<&'static str> {
    c.route_flags(request)
        .unwrap()
        .iter()
        .map(|(flag, _)| flag.flag())
        .collect()
}

/// A zone PATCH needs `--public` only when its body sets `origin`, and a member PATCH
/// or a WAF list PATCH needs `--remove-others` only when it sets `grants` or `items`; a
/// body that is not an object fails closed, and no body sets nothing.
#[test]
fn a_body_rule_reads_the_top_level_keys_of_the_body() {
    let c = client(member());
    let patch = |target: &str, body: Option<&str>| {
        let request = Request::new(Method::Patch, target);
        match body {
            Some(body) => request.raw_json(body.as_bytes().to_vec()),
            None => request,
        }
    };
    let names = |request: &Request| flag_names(&c, request);
    for (target, key, other, expected) in [
        ("/cdn/zones/z1/", "origin", "name", "--public"),
        (
            "/accounts/members/7/",
            "grants",
            "can_billing",
            "--remove-others",
        ),
        (
            "/cdn/lists/blocked/",
            "items",
            "description",
            "--remove-others",
        ),
    ] {
        for body in [
            format!(r#"{{"{key}":{{}}}}"#),
            format!(r#"{{"{key}":null}}"#),
            format!(r#"{{"{other}":1,"{key}":[]}}"#),
            "[]".to_owned(),
            "null".to_owned(),
            "\"x\"".to_owned(),
            "{".to_owned(),
        ] {
            assert_eq!(names(&patch(target, Some(&body))), [expected], "{body}");
        }
        for body in [format!(r#"{{"{other}":1}}"#), "{}".to_owned()] {
            assert_eq!(names(&patch(target, Some(&body))), NONE, "{body}");
        }
        // A key below the top level is not the key.
        let nested = format!(r#"{{"{other}":{{"{key}":1}}}}"#);
        assert_eq!(names(&patch(target, Some(&nested))), NONE);
        assert_eq!(names(&patch(target, None)), NONE);
    }
}

/// A Hub namespace publicity PATCH needs `--public` unless its body is an object that sets
/// `public` to `false`: no body, `{}`, and a body that is not an object fail closed, since
/// swagger calls the route a toggle; a `public` below the top level is not the key, and a
/// key given twice counts as its last copy.
#[test]
fn a_publicity_patch_needs_public_unless_it_makes_the_namespace_private() {
    let c = client(member());
    let patch = |body: Option<&str>| {
        let request = Request::new(Method::Patch, "/registry/me/publicity/");
        match body {
            Some(body) => request.raw_json(body.as_bytes().to_vec()),
            None => request,
        }
    };
    for body in [
        r#"{"public":true}"#,
        r#"{"public":"false"}"#,
        r#"{"public":0}"#,
        r#"{"public":null}"#,
        r#"{"public":false,"public":true}"#,
        "[]",
        "null",
        "{",
        "{}",
        r#"{"name":{"public":false}}"#,
    ] {
        assert_eq!(flag_names(&c, &patch(Some(body))), ["--public"], "{body}");
    }
    assert_eq!(flag_names(&c, &patch(None)), ["--public"]);
    for body in [
        r#"{"public":false}"#,
        r#"{"public":true,"public":false}"#,
        r#"{"name":{"public":true},"public":false}"#,
    ] {
        assert_eq!(flag_names(&c, &patch(Some(body))), NONE, "{body}");
    }
    let get = Request::get("/registry/me/publicity/");
    assert_eq!(flag_names(&c, &get), NONE);
}

/// An App Engine launch, compose update, or compose check is refused when its body sets
/// `secrets` at the top level, or is not a JSON object; otherwise it needs no flag.
#[test]
fn an_app_engine_body_with_secrets_is_refused() {
    let c = client(member());
    for (method, target, hint) in [
        (Method::Post, "/compute/app-engine/apps/", "apps create"),
        (
            Method::Put,
            "/compute/app-engine/apps/vm-1/compose/",
            "apps update --secrets-file",
        ),
        (
            Method::Patch,
            "/compute/app-engine/apps/vm-1/compose",
            "apps update --secrets-file",
        ),
        (Method::Post, "/compute/app-engine/validate", "validate`"),
    ] {
        let with = |body: &str| Request::new(method, target).raw_json(body.as_bytes().to_vec());
        for body in [
            r#"{"compose":"x","secrets":{}}"#,
            r#"{"secrets":null}"#,
            "[]",
            "{",
        ] {
            let error = c.route_flags(&with(body)).unwrap_err();
            assert_eq!(error.code(), Code::Usage, "{target} {body}");
            assert!(error.message().contains("with `secrets`"), "{target}");
            assert!(error.hint().unwrap().contains(hint), "{target}");
        }
        for body in [r#"{"compose":"x"}"#, r#"{"compose":{"secrets":{}}}"#] {
            assert_eq!(flag_names(&c, &with(body)), NONE, "{target} {body}");
        }
        assert_eq!(flag_names(&c, &Request::new(method, target)), NONE);
    }
}

/// A bucket ACL set needs `--public` and then `--remove-others`, whatever its body.
#[test]
fn a_bucket_acl_set_needs_both_flags_whatever_the_body() {
    let c = client(member());
    for body in [r#"{"policy":{}}"#, r#"{"grants":{}}"#, "{}", "[]"] {
        let request = Request::new(Method::Put, "/objectstore/buckets/b/acl/set/")
            .raw_json(body.as_bytes().to_vec());
        assert_eq!(
            flag_names(&c, &request),
            ["--public", "--remove-others"],
            "{body}"
        );
    }
    let bare = Request::new(Method::Put, "/objectstore/buckets/b/acl/set");
    assert_eq!(flag_names(&c, &bare), ["--public", "--remove-others"]);
}

/// An account deletion request is refused whatever the flags, with a hint that points
/// at the console, and the query does not hide it.
#[test]
fn an_account_deletion_request_is_left_to_the_console() {
    let c = client(member());
    let error = c
        .route_flags(&Request::new(Method::Post, "/account/deletion/?a=1"))
        .unwrap_err();
    assert_eq!(error.code(), Code::Usage);
    assert_eq!(
        error.hint(),
        Some("request the deletion in the console, under Settings, Delete Account")
    );
}

/// A Kubernetes cluster's secrets read, GET or HEAD, is refused whatever the flags, with
/// a hint that points at `clusters kubeconfig`.
#[test]
fn a_cluster_secrets_read_is_left_to_the_kubeconfig_command() {
    let c = client(member());
    for method in [Method::Get, Method::Head] {
        for target in [
            "/kubernetes/clusters/7/secrets/",
            "/kubernetes/clusters/7/secrets",
            "/kubernetes/clusters/7/secrets.json",
            "/kubernetes/clusters/7/secrets.json/",
            "/kubernetes/clusters/7/secrets.api",
            "/kubernetes/clusters/7/secrets/?a=1",
            "/api/kubernetes/clusters/7/secrets/?format=json",
            "https://api.hippius.com/api/kubernetes/clusters/7/secrets/",
        ] {
            let error = c.route_flags(&Request::new(method, target)).unwrap_err();
            assert_eq!(error.code(), Code::Usage, "{method} {target}");
            assert_eq!(
                error.message(),
                format!(
                    "`hippius api` does not send `{method} \
                     /api/kubernetes/clusters/<cluster_id>/secrets/`: its answer holds the \
                     cluster's sealed kubeconfig"
                ),
                "{method} {target}"
            );
            assert_eq!(
                error.hint(),
                Some(
                    "run `hippius compute kubernetes clusters kubeconfig`, which opens the \
                     kubeconfig with the cluster key file and writes it to a new file"
                ),
                "{method} {target}"
            );
        }
    }
}

/// A refusal names the method the request sent and the route the guard comes from, with
/// each placeholder as a person types it: a write that borrows another write's refusal
/// on its route names its own method, and a `body` key the refusal depends on is named.
#[test]
fn a_refusal_names_the_method_sent_and_the_route_of_its_guard() {
    let c = client(Selection::Own);
    let message = |method, target: &str, body: Option<&str>| {
        let mut request = Request::new(method, target);
        if let Some(body) = body {
            request = request.raw_json(body.as_bytes().to_vec());
        }
        c.route_flags(&request).unwrap_err().message().to_owned()
    };
    assert_eq!(
        message(Method::Head, "/kubernetes/clusters/7/secrets/", None),
        "`hippius api` does not send `HEAD /api/kubernetes/clusters/<cluster_id>/secrets/`: \
         its answer holds the cluster's sealed kubeconfig"
    );
    assert_eq!(
        message(Method::Put, "/registry/subscribe/", None),
        "`hippius api` does not send `PUT /api/registry/subscribe/`: it reads no current plan \
         first, so it could start a second paid Hub subscription"
    );
    assert_eq!(
        message(
            Method::Patch,
            "/compute/app-engine/apps/v1/compose/",
            Some(r#"{"secrets":{}}"#)
        ),
        "`hippius api` does not send `PATCH /api/compute/app-engine/apps/<vm_id>/compose/` \
         with `secrets`: the body holds the app's secret values"
    );
    assert_eq!(
        message(Method::Delete, "/auth/token/", None),
        "`hippius api` does not send `DELETE /api/auth/token/`: the route hands out the \
         account's API token"
    );
}

/// A file upload's dry run shows the file's name, type and size in place of its bytes, and
/// says the body is a form; no rule reads a form as a JSON body that sets a key, and `Debug`
/// counts its bytes.
#[test]
fn a_file_form_is_described_by_its_file_and_sets_no_key() {
    let c = client(member());
    let form = crate::FileForm::new("file", "a.txt", "text/plain", b"my words").unwrap();
    let request = Request::new(Method::Post, "/support/tickets/7/messages/3/attachments/")
        .file_form(form.clone());
    let doc = c.describe(&request).unwrap();
    assert_eq!(
        doc,
        json!({
            "dry_run": true,
            "method": "POST",
            "url": "https://api.hippius.com/api/support/tickets/7/messages/3/attachments/",
            "account_header": null,
            "project_header": null,
            "billing_header": null,
            "body": {"file": {"filename": "a.txt", "content_type": "text/plain", "bytes": 8}},
            "content_type": "multipart/form-data",
        })
    );
    assert!(!doc.to_string().contains("my words"), "{doc}");
    let shown = format!("{request:?}");
    assert!(
        shown.contains(&format!("body_len: Some({})", form.body().len())),
        "{shown}"
    );
    assert!(!shown.contains("my words"), "{shown}");
    // The body's own `Debug` shows its kind and size, never its bytes or the file's name.
    let body = format!("{:?}", request.body.as_ref().unwrap());
    assert!(body.starts_with("Form(FileForm {"), "{body}");
    assert!(body.contains("size: 8"), "{body}");
    assert!(
        !body.contains("my words") && !body.contains("a.txt"),
        "{body}"
    );
    let json_body = Request::new(Method::Post, "/x/").json(&json!({"password": "hunter2"}));
    let body = format!("{:?}", json_body.body.as_ref().unwrap());
    assert_eq!(body, "Json { len: 22 }");
    // A route whose rule reads the body's `secrets` takes a form as setting nothing.
    let launch = Request::new(Method::Post, "/compute/app-engine/apps/").file_form(form);
    assert_eq!(flag_names(&c, &launch), NONE);
}

#[test]
fn dry_run_describes_without_header_values() {
    let c = client(member());
    let doc = c
        .describe(&Request::new(Method::Post, "/s3/subscription/").json(&json!({"plan": "pro"})))
        .unwrap();
    assert_eq!(
        doc,
        json!({
            "dry_run": true,
            "method": "POST",
            "url": "https://api.hippius.com/api/s3/subscription/",
            "account_header": "acct_0123456789abcdef0123",
            "project_header": null,
            "billing_header": null,
            "body": {"plan": "pro"}
        })
    );
    assert!(!doc.to_string().contains("t0k3n"));
    let refused = c
        .describe(&Request::get("/drive/subscription/"))
        .unwrap_err();
    assert_eq!(refused.code(), Code::AccountScopeUnsupported);
    let not_json = Request::new(Method::Post, "/x/").raw_json(b"{".to_vec());
    assert_eq!(
        client(Selection::Own).describe(&not_json).unwrap()["body"],
        Value::Null
    );
}

const PROJECT: &str = "proj_0a1b2c3d4e5f60718293";
const BILLING: &str = "bill_9f8e7d6c5b4a39281706";
const MEMBER: &str = "acct_0123456789abcdef0123";

/// A client in the project and billing account of the docs' examples. No route takes
/// both, so every route but the personal ones refuses one of them.
fn selecting(account: Selection) -> Client {
    let mut settings = settings("https://api.hippius.com", account);
    settings.project = ProjectId::parse(PROJECT, &Source::Argument).unwrap();
    settings.billing = BillingId::parse(BILLING, &Source::Argument).unwrap();
    Client::new(&settings, Duration::from_secs(5)).unwrap()
}

/// A client in the project of the docs' example, or in its billing account.
fn in_project(account: Selection) -> Client {
    let mut settings = settings("https://api.hippius.com", account);
    settings.project = ProjectId::parse(PROJECT, &Source::Argument).unwrap();
    Client::new(&settings, Duration::from_secs(5)).unwrap()
}

fn on_billing_account(account: Selection) -> Client {
    let mut settings = settings("https://api.hippius.com", account);
    settings.billing = BillingId::parse(BILLING, &Source::Argument).unwrap();
    Client::new(&settings, Duration::from_secs(5)).unwrap()
}

/// The dry run names each scope header it sends, and `null` for one the request goes
/// out without, whether nothing is selected or the route takes no such header, so its
/// shape never depends on the selection.
#[test]
fn a_dry_run_always_shows_the_three_scope_headers() {
    // Each header as `get` reads it, so a missing key (`None`) fails where `null` is
    // expected.
    fn headers(doc: &Value) -> [Option<&Value>; 3] {
        ["account_header", "project_header", "billing_header"].map(|field| doc.get(field))
    }
    let (null, project, billing) = (Value::Null, json!(PROJECT), json!(BILLING));
    let doc = in_project(Selection::Own)
        .describe(&Request::get("/compute/vms/"))
        .unwrap();
    assert_eq!(headers(&doc), [Some(&null), Some(&project), Some(&null)]);
    let doc = on_billing_account(Selection::Own)
        .describe(&Request::get("/billing/credits/balance/"))
        .unwrap();
    assert_eq!(headers(&doc), [Some(&null), Some(&null), Some(&billing)]);
    let doc = selecting(Selection::Own)
        .describe(&Request::get("/ssh-keys/"))
        .unwrap();
    assert_eq!(headers(&doc), [Some(&null); 3]);
    let doc = client(Selection::Own)
        .describe(&Request::get("/compute/vms/"))
        .unwrap();
    let keys: Vec<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "dry_run",
            "method",
            "url",
            "account_header",
            "project_header",
            "billing_header",
            "body"
        ]
    );
    assert_eq!(headers(&doc), [Some(&null); 3]);
}

/// The billing account is checked first, so on a route that takes no selector a billing
/// refusal comes before the project's and the account's.
#[test]
fn the_selector_refusals_come_billing_first() {
    let both = selecting(member());
    for path in ["/drive/subscription/", "/compute/vms/"] {
        let error = both.describe(&Request::get(path)).unwrap_err();
        assert_eq!(error.code(), Code::BillingScopeUnsupported, "{path}");
    }
    let error = both
        .describe(&Request::get("/billing/credits/balance/"))
        .unwrap_err();
    assert_eq!(error.code(), Code::ProjectScopeUnsupported);
    let project = in_project(member());
    let error = project
        .describe(&Request::get("/drive/subscription/"))
        .unwrap_err();
    assert_eq!(error.code(), Code::AccountScopeUnsupported);
    let vms = Request::get("/compute/vms/");
    assert_eq!(project.describe(&vms).unwrap()["project_header"], PROJECT);
    assert_eq!(project.billing_header(&vms).unwrap(), None);
    assert_eq!(
        project.account_header(&vms).unwrap().as_deref(),
        Some(MEMBER)
    );
}

/// A membership on a recurring card route is sent beside a billing account, with both
/// headers, and refused without one.
#[test]
fn a_recurring_card_route_takes_the_account_beside_a_billing_account() {
    let stripe = Request::get("/billing/stripe/active-subscription/");
    let doc = on_billing_account(member()).describe(&stripe).unwrap();
    assert_eq!(doc["account_header"], MEMBER);
    assert_eq!(doc["billing_header"], BILLING);
    let error = client(member()).describe(&stripe).unwrap_err();
    assert_eq!(error.code(), Code::AccountScopeUnsupported);
}

/// A server 403 with a selector code passes through with the hint that fixes it.
#[test]
fn a_403_passes_the_selector_codes_through_with_their_hints() {
    for (code, hint) in [
        (
            "project_scope_unsupported",
            "pass `--project default` to act in the Default project",
        ),
        (
            "billing_scope_unsupported",
            "pass `--billing default` to use the Default billing account",
        ),
    ] {
        let body = format!(r#"{{"code":"{code}","detail":"no"}}"#);
        let sent = Attempt {
            project: true,
            billing: true,
            ..attempt()
        };
        let error = status_error(&StatusAnswer {
            attempt: &sent,
            write: false,
            not_done_on_503: false,
            status: 403,
            body: body.as_bytes(),
            retry_after: None,
            request_id: None,
            location: None,
            body_unread: None,
            token_spellings: &[],
            sent_secrets: &[],
        });
        assert_eq!(error.code().as_str(), code);
        assert_eq!(error.code().exit_code(), 2);
        assert_eq!(error.hint(), Some(hint));
    }
}

/// A scope refusal of a header the request did not carry keeps its code (tenet 4), but
/// its hint names no flag value: none would change the answer.
#[test]
fn a_scope_refusal_without_its_header_names_no_flag() {
    for (code, header) in [
        ("account_scope_unsupported", "X-Hippius-Account"),
        ("project_scope_unsupported", "X-Hippius-Project"),
        ("billing_scope_unsupported", "X-Hippius-Billing"),
    ] {
        let body = format!(r#"{{"code":"{code}"}}"#);
        let error = status_error(&StatusAnswer {
            attempt: &attempt(),
            write: false,
            not_done_on_503: false,
            status: 403,
            body: body.as_bytes(),
            retry_after: None,
            request_id: None,
            location: None,
            body_unread: None,
            token_spellings: &[],
            sent_secrets: &[],
        });
        assert_eq!(error.code().as_str(), code);
        let hint = error.hint().unwrap();
        assert!(hint.contains(&format!("no `{header}`")), "{hint}");
        assert!(!hint.contains("pass `--"), "{hint}");
    }
}

/// A scope refusal of a request that carried that header, and only that one, keeps the hint
/// that names the flag value.
#[test]
fn a_scope_refusal_with_its_header_names_the_flag() {
    for (code, member, project, billing) in [
        ("account_scope_unsupported", true, false, false),
        ("project_scope_unsupported", false, true, false),
        ("billing_scope_unsupported", false, false, true),
    ] {
        let body = format!(r#"{{"code":"{code}"}}"#);
        let error = status_error(&StatusAnswer {
            attempt: &Attempt {
                member,
                project,
                billing,
                ..attempt()
            },
            write: false,
            not_done_on_503: false,
            status: 403,
            body: body.as_bytes(),
            retry_after: None,
            request_id: None,
            location: None,
            body_unread: None,
            token_spellings: &[],
            sent_secrets: &[],
        });
        assert_eq!(error.code().as_str(), code);
        let hint = error.hint().unwrap();
        assert!(hint.starts_with("pass `--"), "{code}: {hint}");
    }
}

/// A precondition shows in the dry run only on the request that carries it. `Debug`
/// says whether a request carries a precondition or an idempotency key, never its value,
/// as it shows nothing else the caller gave but the path.
#[test]
fn dry_run_shows_an_if_match_only_when_set() {
    let c = client(Selection::Own);
    let put = Request::new(Method::Put, "/cdn/zones/z1/waf/rules/").json(&json!({}));
    assert!(c.describe(&put).unwrap().get("if_match").is_none());
    let debug = format!("{put:?}");
    assert!(
        debug.contains("if_match: false, idempotency_key: false"),
        "{debug}"
    );
    let put = put.if_match("v-77").idempotency_key("key-88");
    assert_eq!(c.describe(&put).unwrap()["if_match"], "v-77");
    let debug = format!("{put:?}");
    assert!(
        debug.contains("if_match: true, idempotency_key: true"),
        "{debug}"
    );
    assert!(
        !debug.contains("v-77") && !debug.contains("key-88"),
        "{debug}"
    );
}

#[test]
fn debug_of_a_client_hides_the_token() {
    let text = format!("{:?}", client(Selection::Own));
    assert!(!text.contains("t0k3n"), "{text}");
    assert!(text.contains("has_token: true"), "{text}");
}

/// A request to get the VM `vm_1` from `api.hippius.com`, in the token's own account.
fn attempt() -> Attempt<'static> {
    Attempt {
        action: "get the VM `vm_1`".to_owned(),
        method: Method::Get,
        api_path: "/api/compute/vms/vm_1/",
        host: "api.hippius.com",
        member: false,
        project: false,
        billing: false,
        listed_by: Some("hippius compute vms list"),
        token: TokenFrom::Stored,
    }
}

fn answer(write: bool, status: u16, body: &str) -> Error {
    status_error(&StatusAnswer {
        attempt: &attempt(),
        write,
        not_done_on_503: false,
        status,
        body: body.as_bytes(),
        retry_after: Some("7"),
        request_id: Some("rid".into()),
        location: Some("https://elsewhere/"),
        body_unread: None,
        token_spellings: &[],
        sent_secrets: &[],
    })
}

#[test]
fn every_status_maps_to_its_contract_code() {
    for (status, code) in [
        (400, Code::Validation),
        (401, Code::Auth),
        (402, Code::PaymentRequired),
        (403, Code::Permission),
        (404, Code::NotFound),
        (405, Code::Validation),
        (409, Code::Conflict),
        (412, Code::Conflict),
        (418, Code::Validation),
        (422, Code::Validation),
        (425, Code::Unavailable),
        (429, Code::RateLimited),
        (500, Code::Internal),
        (502, Code::Unavailable),
        (503, Code::Unavailable),
        (504, Code::Unavailable),
        (501, Code::Internal),
        (505, Code::Internal),
        (599, Code::Internal),
        (301, Code::Internal),
        (302, Code::Internal),
        (100, Code::Validation),
    ] {
        assert_eq!(answer(false, status, "").code(), code, "{status}");
    }
}

/// Each account and grant code a 403 may carry keeps its code, a scope refusal its exit 2;
/// any other code is a plain `permission`.
#[test]
fn every_account_refusal_passes_through_and_nothing_else_does() {
    for code in [
        Code::NotAMember,
        Code::AccountScopeUnsupported,
        Code::ProjectScopeUnsupported,
        Code::BillingScopeUnsupported,
        Code::OwnerOnly,
        Code::InsufficientGrant,
        Code::TeamManagementRequired,
        Code::BillingRequired,
    ] {
        let body = format!(r#"{{"code":"{}"}}"#, code.as_str());
        assert_eq!(answer(false, 403, &body).code(), code, "{body}");
    }
    for other in ["usage", "permission", "project_not_found", ""] {
        let body = format!(r#"{{"code":"{other}"}}"#);
        assert_eq!(
            answer(false, 403, &body).code(),
            Code::Permission,
            "{other}"
        );
    }
}

#[test]
fn a_403_passes_account_codes_through() {
    let body = r#"{"code":"owner_only","error":"Only the owner can do this."}"#;
    let error = answer(false, 403, body);
    assert_eq!(error.code(), Code::OwnerOnly);
    let json = error.to_json();
    // The server's text is quoted unchanged, its capital and its period included.
    assert_eq!(
        json["error"]["message"],
        "cannot get the VM `vm_1`: the API says `Only the owner can do this.`"
    );
    assert_eq!(json["error"]["details"]["code"], "owner_only");
    assert_eq!(
        answer(false, 403, r#"{"code":"project_not_found"}"#).code(),
        Code::Permission
    );
}

#[test]
fn message_comes_from_error_detail_or_message_else_the_status() {
    let cases = [
        (r#"{"error":"e"}"#, "the API says `e`"),
        (r#"{"detail":"d"}"#, "the API says `d`"),
        (r#"{"message":"m"}"#, "the API says `m`"),
        (r#"{"error":5,"detail":"d"}"#, "the API says `d`"),
        (r#"{"other":"x"}"#, "the API answered 400"),
        ("not json", "the API answered 400"),
        ("", "the API answered 400"),
        // Django REST framework's field errors, the commonest 400: each
        // field with its messages, the first three in the server's order.
        (
            r#"{"name":["This field is required."]}"#,
            "the API says `name: This field is required.`",
        ),
        (
            r#"{"a":["x","y"],"b":["z"],"c":["w"]}"#,
            "the API says `a: x y; b: z; c: w`",
        ),
        (
            r#"{"a":["x"],"b":["z"],"c":["w"],"d":["v"],"e":["u"]}"#,
            "the API says `a: x; b: z; c: w` and 2 more fields",
        ),
        (
            r#"{"a":["x"],"b":["z"],"c":["w"],"d":["v"]}"#,
            "the API says `a: x; b: z; c: w` and 1 more field",
        ),
        (r#"["Invalid invite."]"#, "the API says `Invalid invite.`"),
        // A field whose errors are not plain text (a nested list item) is left to
        // `details`, and does not count among the others.
        (
            r#"{"rules":[{"port":["bad"]}],"name":["x"]}"#,
            "the API says `name: x`",
        ),
        (r#"{"rules":[{"port":["bad"]}]}"#, "the API answered 400"),
        (r#"{"name":[]}"#, "the API answered 400"),
        ("[1]", "the API answered 400"),
        // A body that is one JSON string is the text itself; a blank one says nothing.
        (r#""Rate limit hit""#, "the API says `Rate limit hit`"),
        (r#""  ""#, "the API answered 400"),
    ];
    for (body, why) in cases {
        assert_eq!(
            answer(false, 400, body).to_string(),
            format!("cannot get the VM `vm_1`: {why}"),
            "{body}"
        );
    }
    // A body that gives no text leaves `details` as the only explanation. The hint holds
    // in both modes: JSON mode already prints `details`, and text mode needs `--json`.
    assert_eq!(
        answer(false, 400, r#"{"other":"x"}"#).hint(),
        Some("check the API's answer in `details`, which `--json` prints")
    );
    assert_eq!(answer(false, 400, r#"{"name":["required"]}"#).hint(), None);
    assert_eq!(answer(false, 400, r#"{"error":"e"}"#).hint(), None);
    // An empty object or list explains nothing, so no hint points at it.
    for empty in ["{}", "[]"] {
        assert_eq!(answer(false, 400, empty).hint(), None, "{empty}");
    }
    assert_eq!(
        answer(false, 400, "not json").to_json()["error"]["details"],
        Value::Null
    );
}

#[test]
fn an_error_body_never_carries_a_one_time_secret_into_details() {
    let error = answer(
        false,
        400,
        concat!(
            r#"{"detail":[{"secret":"s3cr3t","robot_secret":"s3cr3t"}],"secret":"s3cr3t","#,
            r#""credentials":{"password":"s3cr3t"},"access_token":"s3cr3t","#,
            r#""refresh_token":"s3cr3t","ticket":"s3cr3t","setup_key":"s3cr3t","#,
            r#""join_command":"s3cr3t","netbird_setup_key":"s3cr3t","#,
            r#""client_secret":"s3cr3t","encrypted_secret":"s3cr3t","#,
            r#""token":["Invalid invite."],"ok":1}"#
        ),
    );
    let json = error.to_json();
    assert!(!json.to_string().contains("s3cr3t"), "{json}");
    // A bare `token` holds a validation error here, not a secret, so it stays.
    assert_eq!(
        json["error"]["details"],
        serde_json::json!({"detail": [{}], "token": ["Invalid invite."], "ok": 1})
    );
    // Every other spelling of a secret field, in any case and with `_`, `-`, or nothing
    // between its words, is dropped too; a field that only holds such a word is kept, and
    // so is a secret field's list of validation errors, which says why and holds none.
    let error = answer(
        false,
        400,
        concat!(
            r#"{"Password":"s3cr3t","secretKey":"s3cr3t","SECRET-ACCESS-KEY":"s3cr3t","#,
            r#""private_key":"s3cr3t","accessKey":"s3cr3t","api_key":"s3cr3t","#,
            r#""nested":[{"Client-Secret":"s3cr3t"}],"access_key_id":"AKIA","#,
            r#""password_set":true,"secret_access_key":["This field may not be blank."]}"#
        ),
    );
    let json = error.to_json();
    assert!(!json.to_string().contains("s3cr3t"), "{json}");
    assert_eq!(
        json["error"]["details"],
        serde_json::json!({
            "nested": [{}],
            "access_key_id": "AKIA",
            "password_set": true,
            "secret_access_key": ["This field may not be blank."]
        })
    );
    // A spelling no list names is dropped by how it ends: camelCase and acronyms fold
    // like `_`, so `authToken` is `auth_token`, and a name ending in a secret's word is
    // one; a name that only starts with one, or a bare `key`, is kept.
    let error = answer(
        false,
        400,
        concat!(
            r#"{"authToken":"s3cr3t","AuthToken":"s3cr3t","sessionToken":"s3cr3t","#,
            r#""APIKey":"s3cr3t","user_password":"s3cr3t","dbPassphrase":"s3cr3t","#,
            r#""secret_name":"API_KEY","key":"k1","token":"t1"}"#
        ),
    );
    let json = error.to_json();
    assert!(!json.to_string().contains("s3cr3t"), "{json}");
    assert_eq!(
        json["error"]["details"],
        serde_json::json!({"secret_name": "API_KEY", "key": "k1", "token": "t1"})
    );
}

/// Every value a request sends under a secret field is redacted from a field error that
/// repeats it, a number and the strings and numbers nested under the field included; a
/// boolean is not, and a field error of another field is kept as the server wrote it.
#[test]
fn a_field_error_loses_every_value_a_secret_field_sent() {
    let sent = sent_secret_spellings(Some(
        br#"{"password":123456,"api_key":{"id":"key-one-77","parts":["nested-s3cr3t",7.25]},"secret":true,"name":"n"}"#,
    ));
    let error = status_error(&StatusAnswer {
        attempt: &attempt(),
        write: true,
        not_done_on_503: false,
        status: 400,
        body: concat!(
            r#"{"password":["123456 is too common."],"#,
            r#""api_key":["key-one-77 and nested-s3cr3t are taken, 7.25 too; true"],"#,
            r#""name":["123456 is not n"]}"#
        )
        .as_bytes(),
        retry_after: None,
        request_id: None,
        location: None,
        body_unread: None,
        token_spellings: &[],
        sent_secrets: &sent,
    });
    let json = error.to_json();
    assert_eq!(
        json["error"]["details"],
        serde_json::json!({
            "password": ["<redacted> is too common."],
            "api_key": ["<redacted> and <redacted> are taken, <redacted> too; true"],
            "name": ["123456 is not n"]
        })
    );
    let message = json["error"]["message"].as_str().expect("a message");
    for value in ["key-one-77", "nested-s3cr3t", "7.25", "123456 is too"] {
        assert!(!message.contains(value), "{message}");
    }
}

/// Two sent values that overlap where a field error repeats them, and a token that overlaps
/// itself, are each one `<redacted>`: a pass per value, longest first, would leave `-tail-7`
/// of the second value, and one per match would leave `x7` of the token.
#[test]
fn overlapping_secrets_in_an_error_body_are_one_redacted_span() {
    let sent = sent_secret_spellings(Some(
        br#"{"password":"hunter2-Q81","api_key":"Q81-tail-7"}"#,
    ));
    let token = token_spellings("x7x7x7x7");
    let error = status_error(&StatusAnswer {
        attempt: &attempt(),
        write: true,
        not_done_on_503: false,
        status: 400,
        body: concat!(
            r#"{"password":["hunter2-Q81-tail-7 is taken"],"#,
            r#""detail":"bad x7x7x7x7x7 token"}"#
        )
        .as_bytes(),
        retry_after: None,
        request_id: None,
        location: None,
        body_unread: None,
        token_spellings: &token,
        sent_secrets: &sent,
    });
    let json = error.to_json();
    assert_eq!(
        json["error"]["details"],
        serde_json::json!({
            "password": ["<redacted> is taken"],
            "detail": "bad <redacted> token"
        })
    );
    let text = json.to_string();
    for part in ["Q81", "-tail", "x7"] {
        assert!(!text.contains(part), "{text}");
    }
}

/// A JSON body is written into a buffer of its exact size, measured first, so no smaller
/// copy of it was freed on the way.
#[test]
fn a_json_body_is_written_into_a_buffer_of_its_exact_size() {
    use std::io::Write as _;
    let body = json!({"secrets": {"A": "x".repeat(1000)}, "n": [1, 2.5, "é"]});
    let request = Request::new(Method::Post, "/x/").json(&body);
    let Some(Payload::Json(bytes)) = request.body.as_ref() else {
        panic!("a JSON body");
    };
    assert_eq!(bytes.as_slice(), serde_json::to_vec(&body).unwrap());
    assert_eq!(bytes.capacity(), bytes.len());
    let mut count = ByteCount(0);
    count.write_all(b"abc").unwrap();
    count.flush().unwrap();
    assert_eq!(count.0, 3);
}

/// A `Deprecation` or `Sunset` header becomes one warning per route, which names the
/// route and the dates the headers hold in their standard forms, and never the server's
/// other text.
#[test]
fn a_deprecated_route_is_one_warning_with_the_dates_its_headers_hold() {
    let warning = |deprecation, sunset| {
        deprecation_warning(Method::Get, "/api/compute/vms/", deprecation, sunset)
    };
    assert_eq!(warning(None, None), None);
    assert_eq!(
        warning(Some("@1782864000"), Some("Fri, 01 Jan 2027 00:00:00 GMT")).as_deref(),
        Some(
            "the API marks `GET /api/compute/vms/` as deprecated as of 2026-07-01, and it \
             may stop answering on 2027-01-01: a newer `hippius` may send another route"
        )
    );
    assert_eq!(
        warning(Some("true"), None).as_deref(),
        Some(
            "the API marks `GET /api/compute/vms/` as deprecated: a newer `hippius` may send \
             another route"
        )
    );
    let odd = warning(Some("@soon <script>"), Some("next week")).expect("a warning");
    assert!(!odd.contains("soon") && !odd.contains("week"), "{odd}");
    assert!(warning(None, Some("Fri, 01 Jan 2027 00:00:00 GMT")).is_some());
}

/// A client keeps the deprecation warnings of its own answers, one per route whatever fills
/// its placeholders, and a path with no row as it is; a take empties them.
#[test]
fn a_client_keeps_one_deprecation_warning_per_route_until_taken() {
    let c = client(Selection::Own);
    let deprecated = |name: &str| (name == "deprecation").then(|| "true".to_owned());
    let none = |_: &str| None;
    c.note_deprecation(Method::Get, "/api/compute/vms/vm_a/", &deprecated);
    c.note_deprecation(Method::Get, "/api/compute/vms/vm_b/", &deprecated);
    c.note_deprecation(Method::Get, "/api/accounts/", &none);
    c.note_deprecation(Method::Get, "/api/unknown/x/", &deprecated);
    let marks = |route: &str| {
        format!(
            "the API marks `GET {route}` as deprecated: a newer `hippius` may send another route"
        )
    };
    assert_eq!(
        c.take_warnings(),
        [marks("/api/compute/vms/{vm_id}/"), marks("/api/unknown/x/")]
    );
    assert_eq!(c.take_warnings(), Vec::<String>::new());
}

/// A `410 Gone` hints to upgrade `hippius`, whatever its body says, unless it may have been
/// done.
#[test]
fn a_retired_route_hints_to_upgrade() {
    for body in ["", r#"{"detail":"Gone."}"#, r#"{"x":1}"#] {
        let error = answer(false, 410, body);
        assert_eq!(error.code(), Code::Validation, "{body}");
        assert_eq!(error.hint(), Some(RETIRED_HINT), "{body}");
    }
    assert_ne!(answer(true, 400, "").hint(), Some(RETIRED_HINT));
}

#[test]
fn retry_and_side_effects_follow_the_method_and_status() {
    let read_503 = answer(false, 503, "").to_json();
    assert_eq!(read_503["error"]["retryable"], true);
    assert_eq!(read_503["error"]["retry_after_ms"], 7000);
    assert_eq!(read_503["error"]["side_effects"], "none");
    assert_eq!(read_503["error"]["request_id"], "rid");
    let write_503 = answer(true, 503, "").to_json();
    assert_eq!(write_503["error"]["side_effects"], "partial");
    let write_409 = answer(true, 409, "").to_json();
    assert_eq!(write_409["error"]["side_effects"], "none");
    assert_eq!(write_409["error"]["retryable"], false);
    // A redirect answers a write the server received, and `303 See Other` is the usual
    // answer to a POST that was done; only a rejecting 4xx is `none`.
    for status in [301, 302, 303, 307, 308] {
        let redirected = answer(true, status, "");
        assert!(
            matches!(redirected.side_effects(), SideEffects::Partial),
            "{status}"
        );
        assert_eq!(
            redirected.hint(),
            Some("check whether the change was made before running the command again")
        );
        assert!(matches!(
            answer(false, status, "").side_effects(),
            SideEffects::None
        ));
    }
    assert_eq!(answer(false, 429, "").to_json()["error"]["retryable"], true);
    let auth = answer(false, 401, "");
    assert!(auth.hint().unwrap().contains("hippius auth login"));
    let redirect = answer(false, 302, "").to_string();
    assert!(redirect.contains("https://elsewhere/"), "{redirect}");
    let nowhere = status_error(&StatusAnswer {
        attempt: &attempt(),
        write: false,
        not_done_on_503: false,
        status: 301,
        body: b"",
        retry_after: None,
        request_id: None,
        location: None,
        body_unread: None,
        token_spellings: &[],
        sent_secrets: &[],
    });
    assert_eq!(
        nowhere.to_string(),
        "cannot get the VM `vm_1`: the API answered 301 with a redirect and no `Location`"
    );
}

#[test]
fn retry_after_takes_seconds_only() {
    assert_eq!(retry_after_ms(" 3 "), Some(3000));
    assert_eq!(retry_after_ms("Wed, 21 Oct 2015 07:28:00 GMT"), None);
    assert_eq!(retry_after_ms("-1"), None);
    assert_eq!(retry_after_ms(&u64::MAX.to_string()), None);
    // A day is the most taken; past that the value is ignored, not clamped.
    assert_eq!(retry_after_ms("86400"), Some(86_400_000));
    assert_eq!(retry_after_ms("86401"), None);
    assert_eq!(retry_after_ms("18446744073709551"), None);
    assert!(!retry_after_exceeds_limit("86400"));
    assert!(retry_after_exceeds_limit("86401"));
    assert!(retry_after_exceeds_limit("+90000"));
    assert!(retry_after_exceeds_limit("999999999999999999999999999"));
    assert!(!retry_after_exceeds_limit("Wed, 21 Oct 2015 07:28:00 GMT"));
    assert!(!retry_after_exceeds_limit("-1"));
    let normal = Error::new(Failure::Unavailable, "busy");
    assert!(!normal.retry_after_exceeds_limit());
    assert!(
        normal
            .with_retry_after_over_limit()
            .retry_after_exceeds_limit()
    );
}

/// The cut falls on a character boundary, counts the characters left, and never cuts a
/// string of the limit or less.
#[test]
fn server_text_is_cut_on_a_character_and_says_how_much_is_left() {
    let limit = "é".repeat(MAX_QUOTED_CHARS);
    assert_eq!(capped(&limit, "!"), format!("`{limit}`"));
    let over = format!("{limit}éa");
    assert_eq!(
        capped(&over, "!"),
        format!("`{limit}` and 2 more characters!")
    );
    assert_eq!(
        capped(&format!("{limit}a"), ""),
        format!("`{limit}` and 1 more character")
    );
}

/// A version no header can carry came from the server, so it is `internal`, refused
/// before anything is sent.
#[test]
fn an_if_match_no_header_can_carry_is_internal() {
    let c = Client::new(
        &settings("http://127.0.0.1:1", Selection::Own),
        Duration::from_secs(1),
    )
    .unwrap();
    let put = Request::new(Method::Put, "/cdn/zones/z1/waf/rules/")
        .json(&json!({}))
        .if_match("v\u{1}7");
    let error = c.send(&put).unwrap_err();
    assert_eq!(error.code(), Code::Internal);
    let message = error.message();
    assert!(message.contains("`If-Match`"), "{message}");
    assert_eq!(error.http_status(), None);
}

/// A dry run refuses what the HTTP library would refuse to build, as the real run does,
/// and a path or target is quoted, so a backtick in it cannot close the literal.
#[test]
fn a_dry_run_refuses_a_target_the_real_run_cannot_send() {
    let c = client(Selection::Own);
    for path in ["/x/?a=b c", "/account/deletion/ ", "/x/\u{7f}/"] {
        let error = c.describe(&Request::get(path)).unwrap_err();
        assert_eq!(error.code(), Code::Usage, "{path:?}");
        assert_eq!(
            error.hint(),
            Some("write the path with only the characters a URL allows"),
            "{path:?}"
        );
    }
    let error = c.describe(&Request::get("x` then run `y")).unwrap_err();
    let message = error.message();
    let quoted = r"`x\u{60} then run \u{60}y` is not an API path";
    assert!(message.starts_with(quoted), "{message}");
    let error = c.describe(&Request::get("/a/../b`x/")).unwrap_err();
    let message = error.message();
    assert!(
        message.starts_with(r"`/a/../b\u{60}x/` has an empty"),
        "{message}"
    );
}

#[test]
fn unauthenticated_and_stored_token_clients_scrub_prefixed_secrets() {
    let given = Given {
        value: "HTTPS://API.Hippius.com/".to_owned(),
        source: Source::Flag("--api-url"),
    };
    let unauth = Client::unauthenticated(&given, Duration::from_secs(1)).unwrap();
    assert_eq!(unauth.origin_str(), "https://api.hippius.com");
    assert!(unauth.check_token().is_ok());
    let scrubbed = unauth.without_token(
        Error::internal("upstream leaked hipc_pat_SecretToken99 and hipc_dev_Code88")
            .with_details(json!({"detail": "hipc_pat_SecretToken99"})),
    );
    assert!(!scrubbed.to_json().to_string().contains("SecretToken99"));
    assert!(!scrubbed.to_json().to_string().contains("Code88"));

    let tok = crate::config::Token::new("hipc_pat_Stored123456", &Source::Argument).unwrap();
    let stored = Client::for_stored_token(tok, &given, Duration::from_secs(1)).unwrap();
    assert_eq!(stored.origin_str(), "https://api.hippius.com");
    assert!(stored.check_token().is_ok());
}

/// Checks `transport_error` for each case: (error, is a write, code, side effects,
/// retryable), with the request's bytes written or not as `progress` says.
fn check_transport(progress: Progress, cases: Vec<(ureq::Error, bool, Code, &str, bool)>) {
    for (error, write, code, side_effects, retryable) in cases {
        let mapped = transport_error(&error, progress, write, &attempt());
        assert_eq!(mapped.code(), code, "{error}");
        let json = mapped.to_json();
        assert_eq!(json["error"]["side_effects"], side_effects, "{error}");
        assert_eq!(json["error"]["retryable"], retryable, "{error}");
    }
}

#[test]
fn a_request_that_never_left_is_retryable_with_no_side_effects() {
    use std::io::ErrorKind;
    // Before any request byte: whatever the error, nothing reached the server. ureq
    // reports a stalled DNS lookup, connect, or handshake as the global timeout.
    check_transport(
        Progress::Unwritten,
        vec![
            (
                ureq::Error::Timeout(ureq::Timeout::Global),
                true,
                Code::Timeout,
                "none",
                true,
            ),
            (
                ureq::Error::Io(std::io::Error::from(ErrorKind::UnexpectedEof)),
                true,
                Code::Unavailable,
                "none",
                true,
            ),
        ],
    );
    // These say so themselves.
    check_transport(
        Progress::Unwritten,
        vec![
            (
                ureq::Error::ConnectionFailed,
                true,
                Code::Unavailable,
                "none",
                true,
            ),
            (
                ureq::Error::HostNotFound,
                true,
                Code::Unavailable,
                "none",
                true,
            ),
            (
                ureq::Error::Io(ErrorKind::ConnectionRefused.into()),
                true,
                Code::Unavailable,
                "none",
                true,
            ),
            (
                ureq::Error::Io(ErrorKind::NetworkUnreachable.into()),
                true,
                Code::Unavailable,
                "none",
                true,
            ),
        ],
    );
}

#[test]
fn a_request_that_may_have_landed_is_partial_and_not_retryable_for_a_write() {
    check_transport(
        Progress::Written,
        vec![
            (
                ureq::Error::Io(std::io::ErrorKind::NetworkUnreachable.into()),
                true,
                Code::Unavailable,
                "partial",
                false,
            ),
            (
                ureq::Error::Tls("alert while reading"),
                true,
                Code::Unavailable,
                "partial",
                false,
            ),
            (
                ureq::Error::Timeout(ureq::Timeout::Global),
                true,
                Code::Timeout,
                "partial",
                false,
            ),
            (
                ureq::Error::Timeout(ureq::Timeout::Global),
                false,
                Code::Timeout,
                "none",
                true,
            ),
            (
                ureq::Error::Io(std::io::Error::other("reset")),
                true,
                Code::Unavailable,
                "partial",
                false,
            ),
            (
                ureq::Error::BodyStalled,
                false,
                Code::Unavailable,
                "none",
                true,
            ),
            (
                ureq::Error::BodyExceedsLimit(1),
                true,
                Code::Internal,
                "partial",
                false,
            ),
        ],
    );
}

#[test]
fn tls_proxy_and_url_failures_are_not_retryable_and_sent_nothing() {
    check_transport(
        Progress::Unwritten,
        vec![
            (
                ureq::Error::Tls("bad certificate"),
                true,
                Code::Unavailable,
                "none",
                false,
            ),
            (
                ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
                )),
                true,
                Code::Unavailable,
                "none",
                false,
            ),
            (
                ureq::Error::TlsRequired,
                true,
                Code::Unavailable,
                "none",
                false,
            ),
            (
                ureq::Error::ConnectProxyFailed("refused".into()),
                true,
                Code::Unavailable,
                "none",
                false,
            ),
            (
                ureq::Error::InvalidProxyUrl,
                true,
                Code::Unavailable,
                "none",
                false,
            ),
            (
                ureq::Error::RequireHttpsOnly("x".into()),
                true,
                Code::Unavailable,
                "none",
                false,
            ),
            (
                ureq::Error::BadUri("x".into()),
                true,
                Code::Internal,
                "none",
                false,
            ),
        ],
    );
}

#[test]
fn ambiguous_api_paths_are_refused_before_anything_is_sent() {
    let c = client(member());
    for bad in [
        "/ssh-keys/../compute/vms/",
        "/ssh-keys/./x/",
        "/compute/%2e%2e/drive/",
        "/compute/%2E/x/",
        "/compute/vms%2F1/",
        "/compute/vms%5c1/",
        "/compute\\vms/",
        "/..",
        "//compute/vms/",
        "/registry//keys/",
        "https://api.hippius.com/api/registry//keys/",
        "https://api.hippius.com/api/ssh-keys/../drive/",
    ] {
        let error = c.url(&Request::get(bad)).unwrap_err();
        assert_eq!(error.code(), Code::Usage, "{bad}");
    }
    for fine in [
        "/compute/vms/a.b/",
        "/compute/vms/...x/",
        "/compute/x/?next=../y&u=https://z",
        "/compute/x/?q=%2e",
    ] {
        assert!(c.url(&Request::get(fine)).is_ok(), "{fine}");
    }
    // Another origin is refused whatever its path.
    assert_eq!(
        c.url(&Request::get("https://other.example/a/../b"))
            .unwrap_err()
            .code(),
        Code::Usage
    );
}

#[test]
fn a_url_inside_a_query_does_not_make_a_path_a_url() {
    let c = client(Selection::Own);
    assert_eq!(
        c.url(&Request::get("/x/?next=https://y/z")).unwrap(),
        "https://api.hippius.com/api/x/?next=https://y/z"
    );
}

#[test]
fn response_document_refuses_an_empty_or_null_body() {
    for body in [&b""[..], b"  \n", b"null"] {
        for (write, side_effects) in [(false, "none"), (true, "partial")] {
            let response = Response {
                status: 200,
                body: body.to_vec(),
                write,
                action: "read the thing".to_owned(),
                request_id: None,
                date: None,
                token_spellings: Vec::new(),
            };
            let error = response.document().unwrap_err();
            assert_eq!(error.code(), Code::Internal);
            assert_eq!(error.to_json()["error"]["side_effects"], side_effects);
        }
    }
    let response = Response {
        status: 200,
        body: b"[]".to_vec(),
        write: false,
        action: "read the thing".to_owned(),
        request_id: None,
        date: None,
        token_spellings: Vec::new(),
    };
    assert_eq!(response.document().unwrap(), serde_json::json!([]));
}

#[test]
fn response_json_keeps_large_numbers_and_rejects_non_json() {
    let ok = Response {
        status: 200,
        body: br#"{"paid_per_month":99000000000000000000}"#.to_vec(),
        write: false,
        action: "read the thing".to_owned(),
        request_id: None,
        date: None,
        token_spellings: Vec::new(),
    };
    assert_eq!(
        ok.json().unwrap().to_string(),
        r#"{"paid_per_month":99000000000000000000}"#
    );
    assert_eq!(ok.status(), 200);
    let empty = Response {
        status: 204,
        body: b" \n".to_vec(),
        write: false,
        action: "read the thing".to_owned(),
        request_id: None,
        date: None,
        token_spellings: Vec::new(),
    };
    assert_eq!(empty.json().unwrap(), Value::Null);
    let html = Response {
        status: 200,
        body: b"<html>".to_vec(),
        write: false,
        action: "read the thing".to_owned(),
        request_id: None,
        date: None,
        token_spellings: Vec::new(),
    };
    let error = html.json().unwrap_err();
    assert_eq!(error.code(), Code::Internal);
    assert_eq!(error.to_json()["error"]["side_effects"], "none");
    assert_eq!(error.http_status(), Some(200));
    assert_eq!(html.bytes(), b"<html>");
    let written = Response {
        status: 201,
        body: b"<html>".to_vec(),
        write: true,
        action: "read the thing".to_owned(),
        request_id: None,
        date: None,
        token_spellings: Vec::new(),
    };
    let error = written.json().unwrap_err();
    assert_eq!(error.to_json()["error"]["side_effects"], "partial");
    assert_eq!(error.to_json()["error"]["retryable"], false);
    let debug = format!("{written:?}");
    assert!(
        debug.contains("body_len: 6") && !debug.contains("html"),
        "{debug}"
    );
}

#[test]
fn octet_stream_payload_describes_summary_and_withholds_raw_bytes() {
    let c = client(Selection::Own);
    let payload = Payload::Bytes {
        bytes: Zeroizing::new(b"secret-binary-payload".to_vec()),
        shown: json!({"filename": "data.bin", "offset": 0, "bytes": 21}),
    };
    let payload_dbg = format!("{payload:?}");
    assert!(
        payload_dbg.contains("len: 21") && !payload_dbg.contains("secret-binary"),
        "{payload_dbg}"
    );
    assert_eq!(payload.bytes().len(), 21);
    assert!(payload.json().is_none());

    let req = Request::new(Method::Put, "/compute/sandboxes/sbx_1/files/")
        .query("path", "/workspace/data.bin")
        .octet_stream(
            b"secret-binary-payload".to_vec(),
            json!({"filename": "data.bin", "offset": 0, "bytes": 21}),
        );
    let req_dbg = format!("{req:?}");
    assert!(
        req_dbg.contains("body_len: Some(21)") && !req_dbg.contains("secret-binary"),
        "{req_dbg}"
    );
    let described = c.describe(&req).unwrap();
    assert_eq!(described["content_type"], "application/octet-stream");
    assert_eq!(
        described["body"],
        json!({"filename": "data.bin", "offset": 0, "bytes": 21})
    );
    assert!(!described.to_string().contains("secret-binary"));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        let (mut sock, _) = listener.accept().unwrap();
        let mut received = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let n = sock.read(&mut buf).unwrap();
            received.extend_from_slice(&buf[..n]);
            if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n")
                && received.len() >= pos + 4 + 21
            {
                break;
            }
        }
        let raw = String::from_utf8_lossy(&received);
        assert!(
            raw.to_ascii_lowercase()
                .contains("content-type: application/octet-stream"),
            "{raw}"
        );
        assert!(raw.contains("secret-binary-payload"), "{raw}");
        let body = r#"{"ok":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).unwrap();
    });
    let live = Client::new(
        &settings(&format!("http://127.0.0.1:{port}"), Selection::Own),
        Duration::from_secs(5),
    )
    .unwrap();
    let resp = live.send(&req).unwrap();
    assert_eq!(resp.json().unwrap()["ok"], json!(true));
    server.join().unwrap();
}

#[test]
fn sandbox_route_scope_hints_point_strictly_to_sandbox_and_sandbox_read() {
    assert_eq!(
        sandbox_route_scope(Method::Get, "/api/compute/sandboxes/"),
        Some("sandbox:read")
    );
    assert_eq!(
        sandbox_route_scope(Method::Head, "/api/compute/sandboxes/sbx_1/"),
        Some("sandbox:read")
    );
    assert_eq!(
        sandbox_route_scope(Method::Get, "/api/compute/sandboxes/sbx_1/files/"),
        Some("sandbox")
    );
    assert_eq!(
        sandbox_route_scope(Method::Get, "/api/compute/sandboxes/sbx_1/files/list/"),
        Some("sandbox")
    );
    assert_eq!(
        sandbox_route_scope(Method::Post, "/api/compute/sandboxes/"),
        Some("sandbox")
    );
    assert_eq!(
        sandbox_route_scope(Method::Post, "/api/compute/sandboxes/sbx_1/exec/"),
        Some("sandbox")
    );
    assert_eq!(
        sandbox_route_scope(Method::Put, "/api/compute/sandboxes/sbx_1/files/"),
        Some("sandbox")
    );
    assert_eq!(
        sandbox_route_scope(Method::Delete, "/api/compute/sandboxes/sbx_1/"),
        Some("sandbox")
    );
    assert_eq!(sandbox_route_scope(Method::Get, "/api/compute/vms/"), None);

    // Even if an upstream payload carried a stale `required_scope`, sandbox routes strictly hint
    // `sandbox:read` (for metadata GET/HEAD) or `sandbox` (for writes and guest filesystem reads).
    let body = r#"{"error":"insufficient_token_scope","detail":"missing scope","required_scope":"compute"}"#;
    for (method, api_path, token, expected) in [
        (
            Method::Get,
            "/api/compute/sandboxes/",
            TokenFrom::Stored,
            "sandbox:read",
        ),
        (
            Method::Get,
            "/api/compute/sandboxes/",
            TokenFrom::Variable,
            "sandbox:read",
        ),
        (
            Method::Get,
            "/api/compute/sandboxes/sbx_1/files/",
            TokenFrom::Stored,
            ",sandbox`",
        ),
        (
            Method::Post,
            "/api/compute/sandboxes/sbx_1/exec/",
            TokenFrom::Variable,
            "`sandbox` scope",
        ),
    ] {
        let att = Attempt {
            method,
            api_path,
            token,
            ..attempt()
        };
        let err = status_error(&StatusAnswer {
            attempt: &att,
            write: !method.is_read(),
            not_done_on_503: false,
            status: 403,
            body: body.as_bytes(),
            body_unread: None,
            retry_after: None,
            request_id: None,
            location: None,
            token_spellings: &[],
            sent_secrets: &[],
        });
        assert_eq!(err.code(), Code::Permission);
        let hint = err.hint().unwrap();
        assert!(hint.contains(expected), "{hint}");
        assert!(!hint.contains("`compute`"), "{hint}");
        assert!(!hint.contains("`read`"), "{hint}");
    }
}

#[test]
fn non_sandbox_insufficient_scope_hints_validate_required_scope_slug() {
    let acct_body = r#"{"code":"insufficient_token_scope","required_scope":"account"}"#;
    for token in [TokenFrom::Stored, TokenFrom::Variable] {
        let att = Attempt {
            api_path: "/api/ssh-keys/",
            token,
            ..attempt()
        };
        let err = status_error(&StatusAnswer {
            attempt: &att,
            write: false,
            not_done_on_503: false,
            status: 403,
            body: acct_body.as_bytes(),
            body_unread: None,
            retry_after: None,
            request_id: None,
            location: None,
            token_spellings: &[],
            sent_secrets: &[],
        });
        assert!(err.hint().unwrap().contains("`account`"));
    }

    // A login with `--scopes` sets the whole list, so the hint keeps the default scopes:
    // none named when they hold the scope, else all of them and the scope after them
    // (hippius-cli#166).
    for (scope, token, login) in [
        ("dns", TokenFrom::Stored, "`hippius auth login --web` "),
        ("dns", TokenFrom::Variable, "`hippius auth login --web`"),
        (
            "storage:read",
            TokenFrom::Stored,
            "`hippius auth login --web` ",
        ),
        (
            "account",
            TokenFrom::Stored,
            "`hippius auth login --web --scopes billing,compute,dns,read,registry,storage,account`",
        ),
        (
            "account:read",
            TokenFrom::Variable,
            "`hippius auth login --web --scopes \
             billing,compute,dns,read,registry,storage,account:read`",
        ),
    ] {
        let body = format!(r#"{{"code":"insufficient_token_scope","required_scope":"{scope}"}}"#);
        let att = Attempt {
            api_path: "/api/dns/zones/dz_1/",
            token,
            ..attempt()
        };
        let err = status_error(&StatusAnswer {
            attempt: &att,
            write: false,
            not_done_on_503: false,
            status: 403,
            body: body.as_bytes(),
            body_unread: None,
            retry_after: None,
            request_id: None,
            location: None,
            token_spellings: &[],
            sent_secrets: &[],
        });
        let hint = err.hint().unwrap();
        assert!(hint.contains(login), "{hint}");
        assert!(hint.contains(&format!("the `{scope}` scope")), "{hint}");
    }

    // Malformed `required_scope` on a non-sandbox route is never echoed into a hint.
    let bad_scope_body = r#"{"error":"insufficient_token_scope","required_scope":"BAD SCOPE!"}"#;
    let err = status_error(&StatusAnswer {
        attempt: &attempt(),
        write: false,
        not_done_on_503: false,
        status: 403,
        body: bad_scope_body.as_bytes(),
        body_unread: None,
        retry_after: None,
        request_id: None,
        location: None,
        token_spellings: &[],
        sent_secrets: &[],
    });
    assert!(err.hint().is_none());
}

#[test]
fn active_account_and_public_exposure_hints_parse_how_to_activate_and_reject_unsafe_fields() {
    for status in [402, 403] {
        let plain_active = answer(
            true,
            status,
            r#"{"code":"active_account_required","detail":"This feature is available to active accounts."}"#,
        );
        assert_eq!(
            plain_active.hint(),
            Some(
                "activate the account with a `$1` deposit via x402 USDC, Gamma, TAO, or hAlpha \
                 (`$5` minimum by card): run `hippius billing top-up --method x402 --amount 1 --yes` \
                 (see `https://docs.hippius.com/llms.txt`)"
            )
        );

        let custom_active = answer(
            true,
            status,
            r#"{"code":"active_account_required","how_to_activate":{"min_usd":2.5,"card_min_usd":"10","docs":"https://docs.hippius.com/free-tier"}}"#,
        );
        assert_eq!(
            custom_active.hint(),
            Some(
                "activate the account with a `$2.5` deposit via x402 USDC, Gamma, TAO, or hAlpha \
                 (`$10` minimum by card): run `hippius billing top-up --method x402 --amount 2.5 \
                 --yes` (see `https://docs.hippius.com/free-tier`)"
            )
        );

        let plain_exposure = answer(true, status, r#"{"error":"public_exposure_locked"}"#);
        assert_eq!(
            plain_exposure.hint(),
            Some(
                "public buckets, public Hub repos, and custom CDN domains unlock at `$5` in total \
                 payments, or `7` days after the first `$1` payment: run `hippius billing free-tier` \
                 or `hippius billing top-up --method x402 --amount 5 --yes` (see \
                 `https://docs.hippius.com/llms.txt`)"
            )
        );

        let custom_exposure = answer(
            true,
            status,
            r#"{"code":"public_exposure_locked","how_to_activate":{"min_usd_immediate":10,"min_usd_aged":2,"min_account_age_days":14,"docs":"https://evil.example/x"}}"#,
        );
        assert_eq!(
            custom_exposure.hint(),
            Some(
                "public buckets, public Hub repos, and custom CDN domains unlock at `$10` in \
                 total payments, or `14` days after the first `$2` payment: run `hippius billing \
                 free-tier` or `hippius billing top-up --method x402 --amount 10 --yes` (see \
                 `https://docs.hippius.com/llms.txt`)"
            )
        );
    }

    // Unsafe numbers or non-402/403 status fall back safely.
    let bad_nums = answer(
        true,
        403,
        r#"{"code":"public_exposure_locked","how_to_activate":{"total_min_usd":"1;rm","min_usd":true,"age_days":"1.234","docs":"https://docs.hippius.com/`bad`"}}"#,
    );
    assert!(
        bad_nums
            .hint()
            .unwrap()
            .contains("at `$5` in total payments, or `7` days after the first `$1` payment")
    );
    assert!(
        bad_nums
            .hint()
            .unwrap()
            .contains("https://docs.hippius.com/llms.txt")
    );
    assert!(activation_gate_hint(400, Some(&json!({"code": "active_account_required"}))).is_none());
    assert!(activation_gate_hint(403, Some(&json!({"code": "other_code"}))).is_none());
}

#[test]
fn payment_signature_headers_redact_secret_values_and_validate_header_chars() {
    let c = client(Selection::Own);
    let req_v2 = Request::new(Method::Post, "/billing/x402/topup/")
        .query("amount", "1.00")
        .payment_signature(
            PaymentHeader::V2,
            Zeroizing::new("secret_b64_sig_v2".to_owned()),
        );
    assert!(req_v2.has_payment_signature());
    let dry = c.describe(&req_v2).unwrap();
    assert_eq!(dry["payment_header"], "PAYMENT-SIGNATURE");
    assert!(!dry.to_string().contains("secret_b64_sig_v2"));
    let dbg = format!("{req_v2:?}");
    assert!(dbg.contains("PAYMENT-SIGNATURE"));
    assert!(!dbg.contains("secret_b64_sig_v2"));

    let req_v1 = Request::new(Method::Post, "/billing/x402/topup/").payment_signature(
        PaymentHeader::V1,
        Zeroizing::new("secret_b64_sig_v1".to_owned()),
    );
    assert_eq!(c.describe(&req_v1).unwrap()["payment_header"], "X-PAYMENT");
    assert!(check_payment_header(&req_v1).is_ok());

    let bad = Request::new(Method::Post, "/billing/x402/topup/")
        .payment_signature(PaymentHeader::V2, Zeroizing::new("bad\nsig".to_owned()));
    let err = check_payment_header(&bad).unwrap_err();
    assert_eq!(err.code(), Code::Usage);
    assert!(!err.message().contains("bad"));
}

/// A 5xx answer to a POST marked as a sign-in step is not `partial`, as a write's is: the
/// caller states its side effects from the protocol (`Request::exchanges_credential`).
#[test]
fn a_server_error_on_a_sign_in_step_is_left_to_its_caller() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut buf = [0_u8; 4096];
            while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).unwrap();
                assert_ne!(n, 0, "the request ended before its headers");
                received.extend_from_slice(&buf[..n]);
            }
            sock.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        }
    });
    let live = Client::new(
        &settings(&format!("http://127.0.0.1:{port}"), Selection::Own),
        Duration::from_secs(5),
    )
    .unwrap();
    let sign_in = Request::new(Method::Post, "/auth/mnemonic/").exchanges_credential();
    assert!(sign_in.is_credential_exchange());
    let error = live.send(&sign_in).unwrap_err();
    assert_eq!(error.http_status(), Some(503));
    assert!(matches!(error.side_effects(), SideEffects::None));
    let write = Request::new(Method::Post, "/auth/mnemonic/");
    assert!(!write.is_credential_exchange());
    let error = live.send(&write).unwrap_err();
    assert!(matches!(error.side_effects(), SideEffects::Partial));
    server.join().unwrap();
}

/// Sends every connection to one loopback server, so a client can be given any host name.
#[derive(Debug)]
struct ToLoopback(SocketAddr);

impl Resolver for ToLoopback {
    fn resolve(
        &self,
        _: &ureq::http::Uri,
        _: &ureq::config::Config,
        _: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let mut addrs = self.empty();
        addrs.push(self.0);
        Ok(addrs)
    }
}

/// A client of `https://{host}` that reaches `server` in its place and trusts `roots`.
fn loopback_tls_client(host: &str, server: &LoopbackServer, roots: RootCertStore) -> Client {
    let given = Given {
        value: format!("https://{host}"),
        source: Source::Flag("--api-url"),
    };
    let mut client =
        Client::unauthenticated(&given, Duration::from_secs(10)).expect("a valid origin");
    client.agent = api_agent(
        Duration::from_secs(10),
        None,
        Arc::clone(&client.written),
        TlsConnector::new(client_config(roots), client.handshakes.clone()),
        ToLoopback(server.addr),
    );
    client
}

fn trusting(server: &LoopbackServer) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(server.cert_der.clone().into())
        .expect("the test certificate is a trust anchor");
    roots
}

/// Sends two requests over one client of `https://{host}` to a server with only `group`, and
/// returns the warnings taken after each.
fn warnings_of_two_requests(
    group: &'static dyn rustls::crypto::SupportedKxGroup,
    host: &str,
) -> [Vec<String>; 2] {
    crate::tls::install_default();
    let server = LoopbackServer::trusted(group, host, 1);
    let client = loopback_tls_client(host, &server, trusting(&server));
    let taken = [(), ()].map(|()| {
        let answer = client.send(&Request::get("/api/")).expect("an answer");
        assert_eq!(answer.status(), 200);
        client.take_warnings()
    });
    assert_eq!(server.next_group(), Some(group.name()));
    drop(client);
    server.join();
    taken
}

#[test]
fn a_classical_key_exchange_with_the_api_host_is_warned_once() {
    let [first, reused] = warnings_of_two_requests(kx_group::X25519, "api.hippius.com");
    assert_eq!(
        first,
        [
            "the connection to `api.hippius.com` agreed on the classical key exchange `X25519`, \
          not the post-quantum hybrid `X25519MLKEM768`: a recording of this session could be \
          decrypted by a future quantum computer"
        ]
    );
    assert_eq!(reused, Vec::<String>::new());
}

#[test]
fn a_hybrid_key_exchange_or_another_host_is_not_warned() {
    let none = [Vec::<String>::new(), Vec::new()];
    assert_eq!(
        warnings_of_two_requests(kx_group::X25519MLKEM768, "api.hippius.com"),
        none
    );
    assert_eq!(
        warnings_of_two_requests(kx_group::X25519, "staging.hippius.test"),
        none
    );
}

#[test]
fn the_api_connector_refuses_an_untrusted_certificate() {
    crate::tls::install_default();
    let server = LoopbackServer::trusted(kx_group::X25519, "api.hippius.com", 1);
    let client = loopback_tls_client("api.hippius.com", &server, web_roots());
    let error = client
        .send(&Request::get("/api/"))
        .expect_err("the web roots do not hold the test certificate");
    assert!(
        error
            .message()
            .ends_with("the connection to `api.hippius.com` could not be set up"),
        "{error:?}"
    );
    assert!(!error.is_retryable(), "{error:?}");
    assert_eq!(client.take_warnings(), Vec::<String>::new());
    drop(client);
    server.join();
}

#[test]
fn the_api_connector_refuses_a_trusted_certificate_for_another_host() {
    crate::tls::install_default();
    let server = LoopbackServer::trusted(kx_group::X25519, "other.hippius.test", 1);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(server.cert_der.clone().into())
        .expect("the test certificate is a trust anchor");
    let client = loopback_tls_client("api.hippius.com", &server, roots);
    let error = client
        .send(&Request::get("/api/"))
        .expect_err("the certificate names another host");
    assert!(!error.is_retryable(), "{error:?}");
    assert_eq!(client.take_warnings(), Vec::<String>::new());
    drop(client);
    server.join();
}

#[test]
fn a_host_that_is_no_server_name_is_refused_before_a_handshake() {
    crate::tls::install_default();
    let server = LoopbackServer::trusted(kx_group::X25519, "api.hippius.com", 1);
    let client = loopback_tls_client("a..b", &server, web_roots());
    let error = client
        .send(&Request::get("/api/"))
        .expect_err("`a..b` is no server name");
    assert!(
        format!("{error:?}").contains("invalid dns name"),
        "{error:?}"
    );
    drop(client);
    assert_eq!(server.next_group(), None);
    server.join();
}

/// Answers one `CONNECT` with 200 and relays the tunnel to `target`.
fn connect_proxy(target: SocketAddr) -> (SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let addr = listener.local_addr().expect("a bound listener");
    let relay = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().expect("the client connects");
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).expect("the CONNECT head");
            head.push(byte[0]);
        }
        client
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .expect("answer the CONNECT");
        let mut server = std::net::TcpStream::connect(target).expect("reach the server");
        let mut from_client = client.try_clone().expect("clone the socket");
        let mut to_server = server.try_clone().expect("clone the socket");
        let upstream = std::thread::spawn(move || {
            std::io::copy(&mut from_client, &mut to_server).ok();
            to_server.shutdown(std::net::Shutdown::Write).ok();
        });
        std::io::copy(&mut server, &mut client).ok();
        upstream.join().expect("the relay does not panic");
    });
    (addr, relay)
}

#[test]
fn a_classical_key_exchange_through_a_proxy_tunnel_is_warned() {
    crate::tls::install_default();
    let server = LoopbackServer::trusted(kx_group::X25519, "api.hippius.com", 1);
    let (proxy, relay) = connect_proxy(server.addr);
    let mut client = loopback_tls_client("api.hippius.com", &server, trusting(&server));
    client.agent = api_agent(
        Duration::from_secs(10),
        Some(ureq::Proxy::new(&format!("http://{proxy}")).expect("a proxy URL")),
        Arc::clone(&client.written),
        TlsConnector::new(client_config(trusting(&server)), client.handshakes.clone()),
        ToLoopback(proxy),
    );
    let answer = client.send(&Request::get("/api/")).expect("an answer");
    assert_eq!(answer.status(), 200);
    assert_eq!(client.take_warnings().len(), 1);
    assert_eq!(server.next_group(), Some(NamedGroup::X25519));
    drop(client);
    relay.join().expect("the proxy does not panic");
    server.join();
}
