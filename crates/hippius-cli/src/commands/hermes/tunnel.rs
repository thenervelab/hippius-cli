//! `hippius hermes tunnel`: local loopback TCP listener (`127.0.0.1:9119` by default) that mints a
//! fresh single-use 30-second tunnel ticket per incoming TCP connection, connects over `WebSocket`
//! (`{"type":"ready"}` + 30-second `{"type":"ping"}` text keepalives), and splices authenticated
//! end-to-end TLS 1.3 directly to `hermes-gate` (`:443` inside the SEV-SNP CVM, pinned fail-closed
//! to `gate_tls_cert_pem` or `gate_tls_spki_sha256` with `ServerName`
//! `<vm_id>.hermes.hippius.internal`).

use std::io::{self, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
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

enum AcceptedConn {
    Socket(TcpStream),
    AcceptErr(io::Error),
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

    let listener = TcpListener::bind(args.bind).map_err(|err| {
        Error::usage(
            format!(
                "cannot bind local Hermes tunnel listener on {}: {}",
                phrase::quote(args.bind),
                phrase::io_reason(&err)
            ),
            "choose an unused port with `--bind 127.0.0.1:<PORT>` (or `127.0.0.1:0` for an \
             ephemeral port)",
        )
    })?;
    let bound_addr = listener.local_addr().map_err(map_listener_io_err)?;

    announce_tunnel_listening(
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
    )?;

    let served = serve_tunnel_connections(
        ctx,
        &client,
        &listener,
        (vm_id, &base_trust, args.max_connections),
    )?;

    Ok(Printed::Document(json!({
        "vm_id": vm_id.as_str(),
        "bind": bound_addr.ip().to_string(),
        "local_port": bound_addr.port(),
        "url": format!("http://{bound_addr}"),
        "connections_served": served,
    })))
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

fn extract_instance_trust(
    doc: &Value,
    explicit_pin: Option<[u8; 32]>,
) -> Result<BaseInstanceTrust> {
    let view: HermesInstanceView = view_of(doc);
    let cert_pem = view
        .gate_tls_cert_pem
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let inst_pin = view
        .gate_tls_spki_sha256
        .as_deref()
        .or_else(|| {
            view.attestation
                .as_ref()
                .and_then(|att| att.ratls_spki_sha256.as_deref())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|hex| parse_spki_pin_hex(hex, "gate_tls_spki_sha256"))
        .transpose()?;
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
    let tkt: HermesSocketTicketView = view_of(&doc);
    let ticket = tkt
        .ticket
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::internal("the tunnel socket response omitted `ticket`"))?;
    let ws_url = tkt
        .ws_url
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::internal("the tunnel socket response omitted `ws_url`"))?;
    validate_ws_url_for_api(&ws_url, &ticket, client.origin_str())?;

    let ticket_pem = tkt
        .gate_tls_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cert_pem = ticket_pem.or(base_trust.cert_pem.as_deref());

    let ticket_pin = tkt
        .gate_tls_spki_sha256
        .as_deref()
        .or(tkt.tls_spki_sha256.as_deref())
        .or(tkt.ratls_spki_sha256.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|hex| parse_spki_pin_hex(hex, "gate_tls_spki_sha256"))
        .transpose()?;
    let spki_pin = base_trust.spki_pin.or(ticket_pin);

    // Fail closed if neither `gate_tls_cert_pem` nor an SPKI SHA-256 pin is available.
    let trust = resolve_hermes_gate_trust(cert_pem, spki_pin)?;
    let tls_client = build_hermes_tls_client(vm_id.as_str(), &trust)?;

    Ok(VerifiedTunnelTicket {
        ticket,
        ws_url,
        tls_client,
    })
}

fn serve_tunnel_connections(
    ctx: &Context<'_>,
    client: &Client,
    listener: &TcpListener,
    (vm_id, base_trust, max_connections): (&VmId, &BaseInstanceTrust, Option<u64>),
) -> Result<u64> {
    let listener_clone = listener.try_clone().map_err(map_listener_io_err)?;
    let (tx, rx) = sync_channel::<AcceptedConn>(32);
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let api_origin = client.origin_str().to_owned();
    let connect_timeout = TUNNEL_CONNECT_DEADLINE.max(ctx.request_timeout());

    std::thread::scope(|scope| {
        drop(scope.spawn(move || {
            accept_loop(&listener_clone, &tx, max_connections);
        }));
        dispatch_accepted_connections(
            scope,
            (ctx, client, &rx),
            (vm_id, &api_origin, base_trust, connect_timeout),
            &active_sessions,
            max_connections,
        )
    })
}

fn accept_loop(
    listener: &TcpListener,
    tx: &SyncSender<AcceptedConn>,
    max_connections: Option<u64>,
) {
    let mut accepted = 0_u64;
    loop {
        if max_connections.is_some_and(|limit| accepted >= limit) {
            break;
        }
        match listener.accept() {
            Ok((sock, _peer)) => {
                accepted += 1;
                if tx.send(AcceptedConn::Socket(sock)).is_err() {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                drop(tx.send(AcceptedConn::AcceptErr(err)));
                break;
            }
        }
    }
}

fn dispatch_accepted_connections<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    (ctx, client, rx): (&Context<'_>, &Client, &Receiver<AcceptedConn>),
    (vm_id, api_origin, base_trust, connect_timeout): (&VmId, &str, &BaseInstanceTrust, Duration),
    active_sessions: &'scope Arc<AtomicUsize>,
    max_connections: Option<u64>,
) -> Result<u64> {
    let mut served = 0_u64;
    while max_connections.is_none_or(|limit| served < limit) {
        let Ok(item) = rx.recv() else {
            break;
        };
        match item {
            AcceptedConn::AcceptErr(err) => {
                return Err(Error::internal(format!(
                    "local Hermes tunnel accept failed: {err}"
                )));
            }
            AcceptedConn::Socket(mut local_sock) => {
                served += 1;
                if !try_acquire_session_slot(active_sessions) {
                    write_local_http_error(
                        &mut local_sock,
                        "503 Service Unavailable",
                        "too many concurrent local Hermes tunnel connections",
                    );
                    continue;
                }
                match mint_connection_ticket(ctx, client, vm_id, base_trust) {
                    Ok(verified) => {
                        let origin = api_origin.to_owned();
                        drop(scope.spawn(move || {
                            let _slot = SessionSlotGuard(active_sessions);
                            run_one_spliced_connection(
                                local_sock,
                                &verified,
                                &origin,
                                connect_timeout,
                            );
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
        }
    }
    Ok(served)
}

fn try_acquire_session_slot(active: &AtomicUsize) -> bool {
    active
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            (cur < MAX_ACTIVE_TUNNEL_SESSIONS).then_some(cur + 1)
        })
        .is_ok()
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
        assert!(!try_acquire_session_slot(&active));
        active.store(MAX_ACTIVE_TUNNEL_SESSIONS - 1, Ordering::Release);
        assert!(try_acquire_session_slot(&active));
        assert_eq!(active.load(Ordering::Acquire), MAX_ACTIVE_TUNNEL_SESSIONS);
    }
}
