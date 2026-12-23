//! `hippius hermes tunnel`: local loopback TCP listener (`127.0.0.1:9119` by default) that mints a
//! fresh single-use 30-second tunnel ticket per incoming TCP connection, connects over `WebSocket`
//! (`{"type":"ready"}` + 30-second `{"type":"ping"}` text keepalives), and splices TLS 1.3 to the
//! server holding the pinned key, with `ServerName` `<vm_id>.hermes.hippius.internal`.
//!
//! The backend supplies `gate_tls_cert_pem` and `gate_tls_spki_sha256` and asserts that the key
//! is `hermes-gate`'s, inside the SEV-SNP CVM; no attestation evidence for that reaches the CLI.
//! So the key the backend names is never the only trust anchor: the pin is `--pin-spki-sha256`,
//! or the one recorded for this `vm_id` on an earlier run, or, with `--trust-backend-pin` and
//! nothing recorded, the backend's key, recorded now (trust on first use). Every backend key,
//! in the instance answer and in each ticket, must then match the pin.

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hippius::hermes_tunnel::{
    HermesGateTlsClient, build_hermes_tls_client, hermes_gate_cert_spki_sha256,
    hermes_gate_pin_path, load_hermes_gate_pin, parse_spki_pin_hex, resolve_hermes_gate_trust,
    splice_hermes_tls_stream, store_hermes_gate_pin,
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

/// The trust material for every ticket of one run: the certificate the backend's instance answer
/// carried, which only the backend vouches for, and the pin it must match.
#[derive(Clone)]
struct BaseInstanceTrust {
    /// `gate_tls_cert_pem` from the instance answer, unverified.
    cert_pem: Option<String>,
    /// The SPKI SHA-256 every backend key must match: from `--pin-spki-sha256`, the pin file, or
    /// recorded this run under `--trust-backend-pin`.
    local_pin: [u8; 32],
}

/// The key the backend names for `hermes-gate`, from its certificate when it sent one.
struct BackendKey {
    cert_pem: Option<String>,
    spki_sha256: Option<[u8; 32]>,
}

/// Where the run's pin came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatePin {
    /// `--pin-spki-sha256`, with no pin file yet: to be recorded now.
    Flag([u8; 32]),
    /// The pin file, written by an earlier run (and `--pin-spki-sha256` agrees, if passed).
    Stored([u8; 32]),
    /// The backend's key, under `--trust-backend-pin` with no pin file: to be recorded now.
    FirstUse([u8; 32]),
}

impl GatePin {
    fn spki_sha256(self) -> [u8; 32] {
        match self {
            Self::Flag(pin) | Self::Stored(pin) | Self::FirstUse(pin) => pin,
        }
    }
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
    let backend = extract_instance_trust(&inst_doc)?;
    let (pin, pin_file) = resolve_gate_pin(explicit_pin, args.trust_backend_pin, &backend, vm_id)?;
    let pin_hex = hex(pin.spki_sha256());
    let base_trust = BaseInstanceTrust {
        local_pin: pin.spki_sha256(),
        cert_pem: backend.cert_pem,
    };
    // Check the instance's certificate against the pin before binding the local port; each
    // ticket's certificate is checked again when it is minted.
    let trust = resolve_hermes_gate_trust(base_trust.cert_pem.as_deref(), base_trust.local_pin);
    let _validated = build_hermes_tls_client(vm_id.as_str(), &trust)?;

    let listener = match TcpListener::bind(args.bind) {
        Ok(listener) => listener,
        Err(err) => return Err(map_bind_err(args.bind, &err)),
    };
    // Recorded only once the port is bound, so a run that fails before it can serve leaves no
    // pin behind. When the backend names no key (no certificate and no digest), nothing above
    // checked `--pin-spki-sha256`, so a mistyped one is recorded as it is; deleting the pin file
    // resets it.
    record_gate_pin(pin, &pin_file, vm_id)?;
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
                "gate_spki_sha256": pin_hex,
            }
        }),
        &format!(
            "forwarding `http://{bound_addr}` over `TLS 1.3` pinned to the key `{pin_hex}`, which \
             the backend says is the key of `hermes-gate` inside `{vm_id}` (connect Hermes Desktop App or \
             a local browser to `http://{bound_addr}`)"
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
        "gate_spki_sha256": pin_hex,
        "connections_served": served,
    })))
}

/// The pin file of `vm_id` and the pin of this run, from [`choose_gate_pin`]. Reads the pin
/// file; writes nothing.
fn resolve_gate_pin(
    explicit_pin: Option<[u8; 32]>,
    trust_backend: bool,
    backend: &BackendKey,
    vm_id: &VmId,
) -> Result<(GatePin, PathBuf)> {
    let pin_file = hermes_gate_pin_path(&crate::context::config_path()?, vm_id.as_str())?;
    let stored = load_hermes_gate_pin(&pin_file)?;
    let pin = choose_gate_pin(explicit_pin, stored, trust_backend, backend, &pin_file)?;
    Ok((pin, pin_file))
}

/// Records a pin that is not in `pin_file` yet, from `--pin-spki-sha256` or a first use, and
/// says so on stderr. A pin read from the file is left as it is.
fn record_gate_pin(pin: GatePin, pin_file: &Path, vm_id: &VmId) -> Result<()> {
    let (key, source) = match pin {
        GatePin::Stored(_) => return Ok(()),
        GatePin::Flag(key) => (key, "from `--pin-spki-sha256`"),
        GatePin::FirstUse(key) => (key, "on the backend's word (`--trust-backend-pin`)"),
    };
    store_hermes_gate_pin(pin_file, key)?;
    Context::device_notice(&format!(
        "pinned the `hermes-gate` TLS key `{}` of `{vm_id}` in {} {source}; later runs refuse \
         any other key until that file is removed",
        hex(key),
        phrase::quote(pin_file.display())
    ));
    Ok(())
}

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        write!(out, "{b:02x}").expect("writing to a String cannot fail");
        out
    })
}

/// The pin of this run: `explicit` (`--pin-spki-sha256`) or `stored` (read from `pin_file`),
/// which must agree when both are set, else the backend's key when `trust_backend`
/// (`--trust-backend-pin`). A key the backend names must match the pin (`validation`). With no
/// pin, the refusal (`usage`: a flag must change) names the backend's key so the user can
/// compare it out of band; the hint never pre-fills it.
fn choose_gate_pin(
    explicit: Option<[u8; 32]>,
    stored: Option<[u8; 32]>,
    trust_backend: bool,
    backend: &BackendKey,
    pin_file: &Path,
) -> Result<GatePin> {
    let shown_file = phrase::quote(pin_file.display());
    if let (Some(flag), Some(kept)) = (explicit, stored)
        && flag != kept
    {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "`--pin-spki-sha256` `{}` does not match the key `{}` pinned in {shown_file}",
                hex(flag),
                hex(kept)
            ),
        )
        .with_hint(format!(
            "if the instance's key changed on purpose, check the new one out of band, remove \
             {shown_file}, and run again"
        )));
    }
    let asserted = backend.spki_sha256;
    if let Some(pin) = explicit.or(stored) {
        if let Some(other) = asserted.filter(|key| *key != pin) {
            return Err(Error::new(
                Failure::Validation,
                format!(
                    "refusing the `hermes-gate` TLS key `{}` the backend names: it does not \
                     match the pinned key `{}`",
                    hex(other),
                    hex(pin)
                ),
            )
            .with_hint(format!(
                "a backend that names another key may be routing the tunnel to a server other \
                 than `hermes-gate`; if the instance's key changed on purpose, check the new one \
                 out of band, remove {shown_file} if it exists, and pass the new key with \
                 `--pin-spki-sha256`"
            )));
        }
        return Ok(if stored.is_some() {
            GatePin::Stored(pin)
        } else {
            GatePin::Flag(pin)
        });
    }
    match (asserted, trust_backend) {
        (Some(key), true) => Ok(GatePin::FirstUse(key)),
        (Some(key), false) => Err(Error::usage(
            format!(
                "refusing to trust the `hermes-gate` TLS key `{}` on the backend's word alone: \
                 hippius cannot verify that the key is inside the SEV-SNP VM, and no pin is set \
                 for this instance",
                hex(key)
            ),
            format!(
                "compare that key with one obtained out of band, then pass \
                 `--pin-spki-sha256 <HEX64>`, or pass `--trust-backend-pin` to trust it now; \
                 either pins it in {shown_file} for later runs"
            ),
        )),
        (None, _) => Err(Error::usage(
            "refusing an unpinned Hermes tunnel: the backend named no `hermes-gate` TLS key, and \
             no pin is set for this instance",
            "wait until the Hermes instance finishes provisioning its TLS certificate, or pass \
             `--pin-spki-sha256 <HEX64>` with a key obtained out of band",
        )),
    }
}

fn map_bind_err(bind: SocketAddr, err: &io::Error) -> Error {
    Error::usage(
        format!(
            "cannot bind local Hermes tunnel listener on {}: {}",
            phrase::quote(bind),
            phrase::io_reason(err)
        ),
        "choose an unused port with `--bind 127.0.0.1:<PORT>` (or `:0` for an ephemeral port)",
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

/// The key digest a backend answer names, if any. A digest that is not 64 hex digits is the
/// backend's fault, not the invocation's, so it is `validation` (exit 1) and its hint names no
/// flag.
fn parse_optional_spki_hex(raw: Option<&str>) -> Result<Option<[u8; 32]>> {
    let Some(digest) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    parse_spki_pin_hex(digest, "gate_tls_spki_sha256")
        .map(Some)
        .map_err(|_| {
            Error::new(
                Failure::Validation,
                "the backend named a `hermes-gate` TLS key digest (`gate_tls_spki_sha256`) that \
                 is not 64 hexadecimal characters",
            )
            .with_hint(format!(
                "the backend's answer is malformed, so no key was trusted; if it persists, report \
                 it at `{}`",
                hippius::ISSUES_URL
            ))
        })
}

/// The key the instance answer names: the SPKI of `gate_tls_cert_pem` when it is there, else
/// `gate_tls_spki_sha256` (or `attestation.ratls_spki_sha256`). Both are the backend's word.
fn extract_instance_trust(doc: &Value) -> Result<BackendKey> {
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
    let cert_spki = cert_pem
        .as_deref()
        .map(hermes_gate_cert_spki_sha256)
        .transpose()?;
    if let (Some(of_cert), Some(named)) = (cert_spki, inst_pin)
        && of_cert != named
    {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "the backend's `gate_tls_cert_pem` has the key `{}`, which does not match its \
                 `gate_tls_spki_sha256` `{}`",
                hex(of_cert),
                hex(named)
            ),
        ));
    }
    Ok(BackendKey {
        cert_pem,
        spki_sha256: cert_spki.or(inst_pin),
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
    // The certificate and pin in the ticket are the backend's word: they never stand in for the
    // local pin, and must match it.
    let local_pin = base_trust.local_pin;
    if let Some(named) = ticket_pin
        && named != local_pin
    {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "the tunnel ticket's `hermes-gate` TLS key `{}` does not match the pinned key `{}`",
                hex(named),
                hex(local_pin)
            ),
        ));
    }
    // A certificate whose key is not the pin fails here.
    let trust = resolve_hermes_gate_trust(cert_pem, local_pin);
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
    fn a_port_in_use_is_usage_and_its_hint_suggests_an_ephemeral_port() {
        let bind_err = map_bind_err(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9119),
            &io::Error::from(io::ErrorKind::AddrInUse),
        );
        assert_eq!(bind_err.code(), Code::Usage);
        assert!(
            bind_err
                .hint()
                .unwrap()
                .contains("(or `:0` for an ephemeral port)"),
            "{bind_err:?}"
        );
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
        let base = BaseInstanceTrust {
            cert_pem: None,
            local_pin: [0; 32],
        };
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
        // A malformed digest is the backend's fault: `validation`, and the hint names no flag.
        let from_ticket = parse_ticket_document(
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
        .unwrap();
        let from_instance = extract_instance_trust(&json!({"gate_tls_spki_sha256": "not-hex"}))
            .err()
            .unwrap();
        for err in [from_ticket, from_instance] {
            assert_eq!(err.code(), Code::Validation, "{err:?}");
            assert!(err.message().contains("gate_tls_spki_sha256"), "{err:?}");
            let hint = err.hint().unwrap();
            assert!(hint.contains(hippius::ISSUES_URL), "{hint}");
            assert!(!hint.contains("--"), "{hint}");
        }
    }

    const TICKET_ORIGIN: &str = "http://127.0.0.1:9";

    fn ticket(extra: &Value) -> Value {
        let mut doc = json!({"ticket": "t", "ws_url": "ws://127.0.0.1:9/ws"});
        for (key, value) in extra.as_object().unwrap() {
            doc[key] = value.clone();
        }
        doc
    }

    #[test]
    fn parse_ticket_document_refuses_a_backend_key_other_than_the_local_pin() {
        let (pinned_pem, pinned) = hippius::sandbox::test_support::test_hermes_gate_cert("vm-1");
        let (other_pem, other) = hippius::sandbox::test_support::test_hermes_gate_cert("vm-1");
        let local = BaseInstanceTrust {
            cert_pem: None,
            local_pin: pinned,
        };
        // The instance's certificate, the ticket's certificate, or the ticket's pin: each is
        // the backend's word and must match the local pin.
        let from_instance = BaseInstanceTrust {
            cert_pem: Some(other_pem.clone()),
            local_pin: pinned,
        };
        assert_eq!(
            parse_ticket_document(&ticket(&json!({})), TICKET_ORIGIN, "vm-1", &from_instance)
                .err()
                .unwrap()
                .code(),
            Code::Validation
        );
        for changed in [
            json!({"gate_tls_cert_pem": other_pem}),
            json!({"gate_tls_spki_sha256": hex(other)}),
        ] {
            let err = parse_ticket_document(&ticket(&changed), TICKET_ORIGIN, "vm-1", &local)
                .err()
                .unwrap();
            assert_eq!(err.code(), Code::Validation, "{changed}");
        }
        let same = ticket(&json!({
            "gate_tls_cert_pem": pinned_pem,
            "gate_tls_spki_sha256": hex(pinned),
        }));
        assert!(parse_ticket_document(&same, TICKET_ORIGIN, "vm-1", &local).is_ok());
    }

    #[test]
    fn choose_gate_pin_prefers_the_flag_then_the_pin_file_then_first_use_only_when_asked() {
        let (pem, key) = hippius::sandbox::test_support::test_hermes_gate_cert("vm-1");
        let other = [7_u8; 32];
        let pin_file = Path::new("/h/.hippius/hermes-gate-pins/vm-1");
        let names = |spki_sha256| BackendKey {
            cert_pem: None,
            spki_sha256,
        };

        let pin = |explicit, stored, trust, named| {
            choose_gate_pin(explicit, stored, trust, &names(named), pin_file)
        };

        assert_eq!(
            pin(Some(key), None, false, Some(key)).unwrap(),
            GatePin::Flag(key)
        );
        assert_eq!(
            pin(Some(key), None, false, None).unwrap(),
            GatePin::Flag(key)
        );
        assert_eq!(
            pin(Some(key), Some(key), false, Some(key)).unwrap(),
            GatePin::Stored(key)
        );
        assert_eq!(
            pin(None, Some(key), true, Some(key)).unwrap(),
            GatePin::Stored(key)
        );
        assert_eq!(
            pin(None, None, true, Some(key)).unwrap(),
            GatePin::FirstUse(key)
        );
        assert_eq!(GatePin::FirstUse(key).spki_sha256(), key);

        // A flag that differs from the stored pin, or a backend key that differs from either.
        let flag_vs_file = pin(Some(other), Some(key), false, Some(key)).unwrap_err();
        assert_eq!(flag_vs_file.code(), Code::Validation);
        assert!(flag_vs_file.message().contains("--pin-spki-sha256"));
        assert!(flag_vs_file.hint().unwrap().contains("hermes-gate-pins"));
        for (explicit, stored, trust) in [
            (Some(other), None, false),
            (None, Some(other), false),
            (None, Some(other), true),
        ] {
            let changed = pin(explicit, stored, trust, Some(key)).unwrap_err();
            assert_eq!(changed.code(), Code::Validation);
            assert!(changed.message().contains(&hex(key)), "{changed:?}");
            assert!(changed.message().contains(&hex(other)), "{changed:?}");
            assert!(changed.hint().unwrap().contains("hermes-gate-pins"));
        }

        // No pin: a flag must change (`usage`), and the hint never pre-fills the backend's key.
        let untrusted = pin(None, None, false, Some(key)).unwrap_err();
        assert_eq!(untrusted.code(), Code::Usage);
        assert!(untrusted.message().contains(&hex(key)));
        let hint = untrusted.hint().unwrap();
        assert!(hint.contains("--pin-spki-sha256 <HEX64>"), "{hint}");
        assert!(hint.contains("--trust-backend-pin"), "{hint}");
        assert!(!hint.contains(&hex(key)), "{hint}");
        for trust in [false, true] {
            assert_eq!(
                pin(None, None, trust, None).unwrap_err().code(),
                Code::Usage
            );
        }

        let from_cert = extract_instance_trust(&json!({"gate_tls_cert_pem": pem})).unwrap();
        assert_eq!(from_cert.spki_sha256, Some(key));
        let disagree = extract_instance_trust(&json!({
            "gate_tls_cert_pem": pem,
            "gate_tls_spki_sha256": hex(other),
        }))
        .err()
        .unwrap();
        assert_eq!(disagree.code(), Code::Validation);
        let from_attestation =
            extract_instance_trust(&json!({"attestation": {"ratls_spki_sha256": hex(other)}}))
                .unwrap();
        assert_eq!(from_attestation.spki_sha256, Some(other));
    }
}
