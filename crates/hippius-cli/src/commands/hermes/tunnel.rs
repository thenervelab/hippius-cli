//! `hippius hermes tunnel`: local loopback TCP listener (`127.0.0.1:9119` by default) that mints a
//! fresh single-use 30-second tunnel ticket per incoming TCP connection, connects over `WebSocket`
//! (`{"type":"ready"}` + 30-second `{"type":"ping"}` text keepalives), and splices authenticated
//! end-to-end TLS 1.3 directly to `hermes-gate` (`:443` inside the SEV-SNP CVM, pinned fail-closed
//! to `gate_tls_cert_pem` or `gate_tls_spki_sha256` with `ServerName`
//! `<vm_id>.hermes.hippius.internal`).

use std::io::{self, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hippius::hermes_tunnel::{
    HermesGateTlsClient, build_hermes_tls_client, parse_spki_pin_hex, resolve_hermes_gate_trust,
    splice_hermes_tls_stream,
};
use hippius::routes::hermes::{
    self, HermesInstanceView, HermesSocketTicketBody, HermesSocketTicketView,
};
use hippius::sandbox::{WsByteStream, validate_ws_url_for_api};
use hippius::{Client, Code, Error, Failure, Request, Result, phrase, view_of};
use serde_json::{Value, json};

use super::HERMES_LIST_COMMAND;
use crate::cli::{HermesTunnel, VmId};
use crate::commands::Printed;
use crate::context::Context;
use crate::output;

/// Maximum concurrent active tunnel sessions per local `hippius hermes tunnel` listener (`16`,
/// matching `AGENTCORE_TUNNEL_MAX_PER_USER_INSTANCE`).
const MAX_ACTIVE_TUNNEL_SESSIONS: usize = 16;

/// Handshake deadline for upgrading the `WebSocket` and awaiting `{"type":"ready"}` (`30s`).
const TUNNEL_CONNECT_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Default)]
struct BaseInstanceTrust {
    cert_pem: Option<String>,
    spki_pin: Option<[u8; 32]>,
}

struct VerifiedTunnelTicket {
    ticket: String,
    ws_url: String,
    tls_client: HermesGateTlsClient,
}

struct SessionSlotGuard<'a>(&'a AtomicUsize);

impl Drop for SessionSlotGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn run(ctx: &Context<'_>, args: &HermesTunnel) -> Result<Printed> {
    validate_bind_address(args.bind, args.allow_lan)?;
    let explicit_pin = args
        .pin_spki_sha256
        .as_deref()
        .map(|hex| parse_spki_pin_hex(hex, "--pin-spki-sha256"))
        .transpose()?;

    let vm_id = &args.vm.vm_id;
    let instance_req = Request::to(&hermes::INSTANCE, [vm_id])
        .about(format!("get the Hermes instance `{vm_id}`"))
        .listed_by(HERMES_LIST_COMMAND);
    let socket_req = build_socket_ticket_request(vm_id);

    let client = ctx.load_authed_client()?;
    if ctx.dry_run() {
        return ctx
            .dry_run_of(&client, &[&instance_req, &socket_req])
            .map(Printed::from);
    }

    let inst_doc = ctx.send(&client, &instance_req)?.document()?;
    let base_trust = extract_instance_trust(&inst_doc, explicit_pin)?;
    // Validate any already-present trust material eagerly before binding the local port; if the
    // instance response omits both `gate_tls_cert_pem` and `gate_tls_spki_sha256`, per-connection
    // socket ticket minting must still supply one or fail closed.
    if base_trust.cert_pem.is_some() || base_trust.spki_pin.is_some() {
        let trust = resolve_hermes_gate_trust(base_trust.cert_pem.as_deref(), base_trust.spki_pin)?;
        let _validated = build_hermes_tls_client(vm_id.as_str(), &trust)?;
    }

    let listener = match TcpListener::bind(args.bind) {
        Ok(listener) => listener,
        Err(err) => return Err(map_bind_err(args.bind, &err)),
    };
    let bound_addr = listener.local_addr().map_err(map_listener_io_err)?;
    let connect_timeout = TUNNEL_CONNECT_DEADLINE.max(ctx.request_timeout());
    let mut mint_ticket = || mint_connection_ticket(ctx, &client, vm_id, &base_trust);

    let served = announce_tunnel_listening(
        ctx,
        &json!({
            "listening": {
                "vm_id": vm_id.as_str(),
                "bind": bound_addr.ip().to_string(),
                "local_port": bound_addr.port(),
                "url": format!("http://{bound_addr}"),
            }
        }),
        &format!(
            "forwarding `http://{bound_addr}` to `hermes-gate` inside `{vm_id}` over end-to-end \
             TLS 1.3 (connect Hermes Desktop App or a local browser to `http://{bound_addr}`)"
        ),
        output::write_line,
    )
    .and_then(|()| {
        serve_tunnel_connections(
            &listener,
            &mut mint_ticket,
            (client.origin_str(), connect_timeout),
            (args.max_connections, MAX_ACTIVE_TUNNEL_SESSIONS),
        )
    })?;

    Ok(Printed::Document(json!({
        "vm_id": vm_id.as_str(),
        "bind": bound_addr.ip().to_string(),
        "local_port": bound_addr.port(),
        "url": format!("http://{bound_addr}"),
        "connections_served": served,
    })))
}

fn map_bind_err(bind: SocketAddr, err: &io::Error) -> Error {
    Error::usage(
        format!(
            "cannot bind local Hermes tunnel listener on {}: {}",
            phrase::quote(bind),
            phrase::io_reason(err)
        ),
        "choose an unused port with `--bind 127.0.0.1:<PORT>` (or `127.0.0.1:0` for an ephemeral \
         port)",
    )
}

/// Refuses non-loopback `--bind` addresses unless `--allow-lan` was explicitly passed, preventing
/// accidental exposure of the local Hermes dashboard tunnel on `0.0.0.0` or `[::]`.
pub(super) fn validate_bind_address(bind: SocketAddr, allow_lan: bool) -> Result<()> {
    if !bind.ip().is_loopback() && !allow_lan {
        return Err(Error::usage(
            format!(
                "refusing non-loopback bind address `{bind}` without `--allow-lan`: binding on a \
                 LAN or wildcard interface exposes the local Hermes tunnel beyond this machine"
            ),
            "bind to loopback (`--bind 127.0.0.1:9119` or `--bind [::1]:9119`), or pass \
             `--allow-lan` to permit LAN access",
        ));
    }
    Ok(())
}

fn build_socket_ticket_request(vm_id: &VmId) -> Request {
    Request::to(&hermes::INSTANCE_SOCKETS, [vm_id])
        .json(&HermesSocketTicketBody { kind: "tunnel" })
        .about(format!(
            "mint a single-use tunnel ticket for Hermes instance `{vm_id}`"
        ))
        .listed_by(HERMES_LIST_COMMAND)
}

fn parse_optional_spki_hex(raw: Option<&str>) -> Result<Option<[u8; 32]>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(hex) => parse_spki_pin_hex(hex, "gate_tls_spki_sha256").map(Some),
        None => Ok(None),
    }
}

fn extract_instance_trust(
    doc: &Value,
    explicit_pin: Option<[u8; 32]>,
) -> Result<BaseInstanceTrust> {
    let view: HermesInstanceView = view_of(doc);
    let cert_pem = view
        .gate_tls_cert_pem
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let att_pin = view
        .attestation
        .as_ref()
        .and_then(|att| att.ratls_spki_sha256.as_deref());
    let inst_pin = parse_optional_spki_hex(view.gate_tls_spki_sha256.as_deref().or(att_pin))?;
    Ok(BaseInstanceTrust {
        cert_pem,
        spki_pin: explicit_pin.or(inst_pin),
    })
}

fn mint_connection_ticket(
    ctx: &Context<'_>,
    client: &Client,
    vm_id: &VmId,
    base_trust: &BaseInstanceTrust,
) -> Result<VerifiedTunnelTicket> {
    let req = build_socket_ticket_request(vm_id);
    let doc = ctx.send(client, &req)?.document()?;
    parse_ticket_document(&doc, client.origin_str(), vm_id.as_str(), base_trust)
}

fn parse_ticket_document(
    doc: &Value,
    api_origin: &str,
    vm_id: &str,
    base_trust: &BaseInstanceTrust,
) -> Result<VerifiedTunnelTicket> {
    let tkt: HermesSocketTicketView = view_of(doc);
    let Some(ticket) = tkt.ticket.filter(|s| !s.is_empty()) else {
        return Err(Error::internal(
            "the tunnel socket response omitted `ticket`",
        ));
    };
    let Some(ws_url) = tkt.ws_url.filter(|s| !s.is_empty()) else {
        return Err(Error::internal(
            "the tunnel socket response omitted `ws_url`",
        ));
    };
    validate_ws_url_for_api(&ws_url, &ticket, api_origin)?;

    let ticket_pem = tkt
        .gate_tls_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cert_pem = ticket_pem.or(base_trust.cert_pem.as_deref());

    let ticket_pin = parse_optional_spki_hex(
        tkt.gate_tls_spki_sha256
            .as_deref()
            .or(tkt.tls_spki_sha256.as_deref())
            .or(tkt.ratls_spki_sha256.as_deref()),
    )?;
    let spki_pin = base_trust.spki_pin.or(ticket_pin);

    // Fail closed if neither `gate_tls_cert_pem` nor an SPKI SHA-256 pin is available.
    let trust = resolve_hermes_gate_trust(cert_pem, spki_pin)?;
    let tls_client = build_hermes_tls_client(vm_id, &trust)?;

    Ok(VerifiedTunnelTicket {
        ticket,
        ws_url,
        tls_client,
    })
}

type TicketMinter<'m> = dyn FnMut() -> Result<VerifiedTunnelTicket> + 'm;

fn serve_tunnel_connections(
    listener: &TcpListener,
    mint_ticket: &mut TicketMinter<'_>,
    (api_origin, connect_timeout): (&str, Duration),
    (max_connections, max_active_sessions): (Option<u64>, usize),
) -> Result<u64> {
    let active_sessions = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut served = 0_u64;
        while max_connections.is_none_or(|limit| served < limit) {
            let (mut local_sock, _peer) = listener.accept().map_err(map_listener_io_err)?;
            served += 1;
            if !try_acquire_session_slot(&active_sessions, max_active_sessions) {
                write_local_http_error(
                    &mut local_sock,
                    "503 Service Unavailable",
                    "too many concurrent local Hermes tunnel connections",
                );
                continue;
            }
            match mint_ticket() {
                Ok(verified) => {
                    let origin = api_origin.to_owned();
                    let active_ref = &active_sessions;
                    drop(scope.spawn(move || {
                        let _slot = SessionSlotGuard(active_ref);
                        run_one_spliced_connection(local_sock, &verified, &origin, connect_timeout);
                    }));
                }
                Err(err) if is_fatal_ticket_error(&err) => {
                    active_sessions.fetch_sub(1, Ordering::AcqRel);
                    write_local_http_error(&mut local_sock, "502 Bad Gateway", err.message());
                    return Err(err);
                }
                Err(err) => {
                    active_sessions.fetch_sub(1, Ordering::AcqRel);
                    let status = if err.code() == Code::RateLimited {
                        "429 Too Many Requests"
                    } else {
                        "502 Bad Gateway"
                    };
                    write_local_http_error(&mut local_sock, status, err.message());
                }
            }
        }
        Ok(served)
    })
}

fn try_acquire_session_slot(active: &AtomicUsize, max_active: usize) -> bool {
    let prev = active.fetch_add(1, Ordering::AcqRel);
    if prev < max_active {
        return true;
    }
    active.fetch_sub(1, Ordering::AcqRel);
    false
}

fn is_fatal_ticket_error(err: &Error) -> bool {
    matches!(err.code(), Code::Auth | Code::Permission | Code::NotFound)
}

fn run_one_spliced_connection(
    mut local_sock: TcpStream,
    verified: &VerifiedTunnelTicket,
    api_origin: &str,
    connect_timeout: Duration,
) {
    let deadline = Instant::now() + connect_timeout;
    let mut ws = match WsByteStream::connect_hermes_for_api(
        &verified.ws_url,
        &verified.ticket,
        api_origin,
        deadline,
    ) {
        Ok(ws) => ws,
        Err(err) => {
            write_local_http_error(&mut local_sock, "502 Bad Gateway", err.message());
            return;
        }
    };
    let _outcome = splice_hermes_tls_stream(local_sock, &mut ws, &verified.tls_client);
}

fn write_local_http_error(sock: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    drop(sock.set_write_timeout(Some(Duration::from_secs(2))));
    drop(sock.write_all(resp.as_bytes()));
    drop(sock.flush());
    drop(sock.shutdown(Shutdown::Both));
}

fn announce_tunnel_listening(
    ctx: &Context<'_>,
    ready: &Value,
    text: &str,
    write: impl FnOnce(&[u8]) -> io::Result<()>,
) -> Result<()> {
    match ctx.mode() {
        output::Mode::Text => {
            Context::device_notice(text);
            Ok(())
        }
        output::Mode::Json => match write(format!("{ready}\n").as_bytes()) {
            Ok(()) => Ok(()),
            Err(lost) if lost.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(lost) => Err(Error::internal(format!(
                "cannot write to stdout where the Hermes tunnel listens: {}",
                phrase::io_reason(&lost)
            ))),
        },
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn map_listener_io_err(err: io::Error) -> Error {
    Error::new(
        Failure::Unavailable,
        format!("local Hermes tunnel socket failure: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn non_loopback_bind_is_refused_unless_allow_lan_is_set() {
        let lo_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9119);
        let lo_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9119);
        assert!(validate_bind_address(lo_v4, false).is_ok());
        assert!(validate_bind_address(lo_v6, false).is_ok());

        let wildcard_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9119);
        let lan_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 9119);
        let wildcard_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9119);
        for addr in [wildcard_v4, lan_v4, wildcard_v6] {
            let err = validate_bind_address(addr, false).unwrap_err();
            assert_eq!(err.code(), Code::Usage);
            assert!(err.message().contains("--allow-lan"));
            assert!(validate_bind_address(addr, true).is_ok());
        }
    }

    #[test]
    fn session_slot_acquisition_caps_at_max_active_sessions() {
        let active = AtomicUsize::new(MAX_ACTIVE_TUNNEL_SESSIONS);
        assert!(!try_acquire_session_slot(
            &active,
            MAX_ACTIVE_TUNNEL_SESSIONS
        ));
        active.store(MAX_ACTIVE_TUNNEL_SESSIONS - 1, Ordering::Release);
        assert!(try_acquire_session_slot(
            &active,
            MAX_ACTIVE_TUNNEL_SESSIONS
        ));
        assert_eq!(active.load(Ordering::Acquire), MAX_ACTIVE_TUNNEL_SESSIONS);
    }

    #[test]
    fn announce_and_serve_loop_cover_broken_pipe_disk_full_503_429_fatal_and_accept_err() {
        use std::io::Read as _;

        use clap::Parser as _;

        let cli = crate::cli::Cli::try_parse_from(["hippius", "version"]).unwrap();
        let terminal = output::Terminal::detect();
        let json_ctx = Context::new(
            &cli.global,
            &terminal,
            output::Mode::Json,
            &[],
            crate::spec::Asks::Never,
        );
        let ready = json!({"listening": {"local_port": 9119}});
        let mut written = Vec::new();
        announce_tunnel_listening(&json_ctx, &ready, "unused", |bytes| {
            written.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap();
        assert_eq!(written, b"{\"listening\":{\"local_port\":9119}}\n");

        announce_tunnel_listening(&json_ctx, &ready, "", |_| {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        })
        .unwrap();
        let lost =
            announce_tunnel_listening(&json_ctx, &ready, "", |_| Err(io::Error::other("full")))
                .unwrap_err();
        assert_eq!(lost.code(), Code::Internal);
        assert_eq!(
            map_listener_io_err(io::Error::other("sock")).code(),
            Code::Unavailable
        );
        let bind_err = map_bind_err(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9119),
            &io::Error::from(io::ErrorKind::AddrInUse),
        );
        assert_eq!(bind_err.code(), Code::Usage);

        // 503 when max_active_sessions == 0
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_503 = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let mut buf = String::new();
            s.read_to_string(&mut buf).unwrap();
            buf
        });
        let mut step = 0_u8;
        let mut scripted_minter = || -> Result<VerifiedTunnelTicket> {
            step += 1;
            if step == 1 {
                Err(Error::new(Failure::RateLimited, "slow down"))
            } else {
                Err(Error::new(Failure::Auth, "token revoked"))
            }
        };
        let served = serve_tunnel_connections(
            &listener,
            &mut scripted_minter,
            ("https://api.hippius.com", Duration::from_secs(1)),
            (Some(1), 0),
        )
        .unwrap();
        assert_eq!(served, 1);
        assert!(
            client_503
                .join()
                .unwrap()
                .starts_with("HTTP/1.1 503 Service Unavailable\r\n")
        );

        // 429 on RateLimited (keeps serving) followed by 502 + exit on fatal Auth error
        let client_errs = std::thread::spawn(move || {
            let mut s1 = TcpStream::connect(addr).unwrap();
            let mut r1 = String::new();
            s1.read_to_string(&mut r1).unwrap();

            let mut s2 = TcpStream::connect(addr).unwrap();
            let mut r2 = String::new();
            s2.read_to_string(&mut r2).unwrap();
            (r1, r2)
        });
        let fatal = serve_tunnel_connections(
            &listener,
            &mut scripted_minter,
            ("https://api.hippius.com", Duration::from_secs(1)),
            (None, 2),
        )
        .unwrap_err();
        assert_eq!(fatal.code(), Code::Auth);
        let (r1, r2) = client_errs.join().unwrap();
        assert!(r1.starts_with("HTTP/1.1 429 Too Many Requests\r\n"), "{r1}");
        assert!(r2.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{r2}");

        // Non-blocking listener with no pending connection hits accept() -> map_listener_io_err
        listener.set_nonblocking(true).unwrap();
        let accept_err = serve_tunnel_connections(
            &listener,
            &mut scripted_minter,
            ("https://api.hippius.com", Duration::from_secs(1)),
            (Some(1), 2),
        )
        .unwrap_err();
        assert_eq!(accept_err.code(), Code::Unavailable);
    }

    #[test]
    fn parse_ticket_document_rejects_missing_fields_and_invalid_spki() {
        // `parse_ticket_document` validates `ticket`, `ws_url`, and `gate_tls_spki_sha256`
        let base = BaseInstanceTrust::default();
        assert_eq!(
            parse_ticket_document(&json!({}), "http://127.0.0.1:9", "vm-1", &base)
                .err()
                .unwrap()
                .code(),
            Code::Internal
        );
        assert_eq!(
            parse_ticket_document(&json!({"ticket": "t"}), "http://127.0.0.1:9", "vm-1", &base)
                .err()
                .unwrap()
                .code(),
            Code::Internal
        );
        assert_eq!(
            parse_ticket_document(
                &json!({
                    "ticket": "t",
                    "ws_url": "ws://127.0.0.1:9/ws",
                    "gate_tls_spki_sha256": "not-hex",
                }),
                "http://127.0.0.1:9",
                "vm-1",
                &base,
            )
            .err()
            .unwrap()
            .code(),
            Code::Usage
        );
    }
}
