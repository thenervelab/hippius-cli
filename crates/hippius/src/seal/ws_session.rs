//! JSON-framed RFC 6455 WebSocket client session for customer-held disk-key rendezvous
//! (`POST /api/compute/vms/<vm_id>/unlock-ticket/` ->
//! `wss://.../ws/compute/vms/<vm_id>/unlock/?ticket=<ticket>`).
//!
//! Shares outer `ureq` `WebPKI` TLS, scheme/host parity enforcement, HTTP/1.1 `101` upgrade, and
//! RFC 6455 frame masking with [`crate::sandbox::ws_tunnel::WsByteStream`].

#![forbid(unsafe_code)]

use std::io;
use std::time::Instant;

use base64ct::{Base64, Encoding as _};
use serde::{Deserialize, Serialize};

use crate::app_verify::amd::Product;
use crate::app_verify::ratls::IO_TIMED_OUT;
use crate::error::{Error, Failure, Result};
use crate::sandbox::ws_tunnel::{
    OPCODE_CLOSE, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT, WsByteStream, map_tunnel_error_code,
};

use super::grammar::KeyMode;
use super::protocol::{
    GUARDIAN_MAX_REQUEST_BYTES, GUARDIAN_MAX_RESPONSE_BYTES, GuardianEvent, LocalGuardianEngine,
};

/// Verified unlock outcome returned once [`run_unlock_ws_session`] releases `share_C` (and, in
/// `customer` mode, confirms the M2 volume stamp).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnlockSessionOutcome {
    /// Target `vm_id`.
    pub vm_id: String,
    /// Always `true` when returned via `Ok`.
    pub unlocked: bool,
    /// Verified key custody mode (`customer` or `split`).
    pub key_mode: KeyMode,
    /// Released `share_C` version (`>= 1`).
    pub share_c_version: u32,
    /// Confirmed M2 volume stamp (`Some(target)` in `customer` mode, `None` in `split` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_stamp: Option<u64>,
    /// Verified AMD EPYC product family (`Milan`, `Genoa`, or `Turin`).
    pub product: String,
    /// Verified chip ID in lowercase hex.
    pub chip_id: String,
    /// Verified 48-byte SEV-SNP launch measurement in 96 lowercase hex digits.
    pub measurement: String,
}

#[derive(Debug, Deserialize)]
struct IncomingWsFrame {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    req_id: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    body_b64: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Debug, Serialize)]
struct OutgoingGuardianResponse<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    req_id: &'a str,
    status: u16,
    body_b64: String,
}

struct PendingRelease {
    key_mode: KeyMode,
    share_c_version: u32,
    product: Product,
    chip_id_hex: String,
    measurement_hex: String,
}

/// Target parameters for a single-VM WebSocket unlock session.
#[derive(Clone, Copy, Debug)]
pub struct WsUnlockTarget<'a> {
    /// WebSocket URL returned by `POST /api/compute/vms/<vm_id>/unlock-ticket/`.
    pub ws_url: &'a str,
    /// Single-use unlock ticket query parameter.
    pub ticket: &'a str,
    /// Configured API origin URL for scheme/host parity enforcement.
    pub api_origin_url: &'a str,
    /// Target `vm_id`.
    pub vm_id: &'a str,
}

/// Connects to `target.ws_url?ticket=<ticket>` (enforcing scheme/host parity with
/// `target.api_origin_url`), awaits `{"type":"ready"}`, and serves relayed
/// `/v1/guardian/{nonce,release,stamp/confirm}` CBOR requests through `engine` until
/// `target.vm_id` finishes unlocking or `deadline` expires.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if local SEV-SNP verification denies the release, a
/// [`Failure::Timeout`] error if `deadline` expires before the guest finishes unlocking, or a
/// [`Failure::Unavailable`] / [`Failure::Auth`] error on WebSocket transport failure.
pub fn run_unlock_ws_session(
    target: WsUnlockTarget<'_>,
    deadline: Instant,
    engine: &mut LocalGuardianEngine<'_>,
) -> Result<UnlockSessionOutcome> {
    let mut ws = WsByteStream::connect_unlock_for_api(
        target.ws_url,
        target.ticket,
        target.api_origin_url,
        deadline,
    )?;
    drive_ws_loop(&mut ws, target.vm_id, engine)
}

fn drive_ws_loop(
    ws: &mut WsByteStream,
    vm_id: &str,
    engine: &mut LocalGuardianEngine<'_>,
) -> Result<UnlockSessionOutcome> {
    let mut released: Option<PendingRelease> = None;

    loop {
        let (opcode, payload) = match ws.read_server_frame() {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                return Err(Error::new(
                    Failure::Unavailable,
                    format!(
                        "guardian unlock session for the VM `{vm_id}` closed before key release \
                         completed"
                    ),
                )
                .with_hint(format!(
                    "run `hippius compute vms get {vm_id}` to inspect `boot_phase` and `guardian_wait`, \
                     then retry `hippius compute vms unlock {vm_id}`"
                )));
            }
            Err(err) => return Err(map_ws_io_err(&err, vm_id)),
        };

        match opcode {
            OPCODE_TEXT => {
                let frame: IncomingWsFrame = match serde_json::from_slice(&payload) {
                    Ok(f) => f,
                    Err(_) => {
                        return Err(Error::new(
                            Failure::Unavailable,
                            "guardian unlock bridge sent malformed JSON control frame",
                        ));
                    }
                };
                match frame.kind.as_str() {
                    "guardian_request" => {
                        if let Some(done) =
                            handle_relayed_request(ws, vm_id, engine, &frame, &mut released)?
                        {
                            send_close_best_effort(ws);
                            return Ok(done);
                        }
                    }
                    "error" => {
                        return Err(map_tunnel_error_code(
                            frame.code.as_deref().unwrap_or("unknown"),
                        ));
                    }
                    "closed" => {
                        return Err(Error::new(
                            Failure::Unavailable,
                            format!(
                                "guardian unlock bridge closed the session for `{vm_id}` before \
                                 unlock completed"
                            ),
                        ));
                    }
                    "pong" | "ready" => {}
                    other => {
                        return Err(Error::new(
                            Failure::Unavailable,
                            format!("guardian unlock bridge sent unsupported frame `{other}`"),
                        ));
                    }
                }
            }
            OPCODE_PING => {
                let res = ws
                    .write_masked_frame(OPCODE_PONG, &payload)
                    .and_then(|()| ws.maybe_send_idle_ping());
                ws_io(res, vm_id)?;
            }
            OPCODE_PONG => {}
            OPCODE_CLOSE => {
                return Err(Error::new(
                    Failure::Unavailable,
                    format!(
                        "guardian unlock WebSocket closed before the VM `{vm_id}` completed unlock"
                    ),
                ));
            }
            other => {
                return Err(Error::new(
                    Failure::Unavailable,
                    format!(
                        "guardian unlock bridge sent unexpected WebSocket opcode `0x{other:02x}`"
                    ),
                ));
            }
        }
    }
}

fn handle_relayed_request(
    ws: &mut WsByteStream,
    vm_id: &str,
    engine: &mut LocalGuardianEngine<'_>,
    frame: &IncomingWsFrame,
    released: &mut Option<PendingRelease>,
) -> Result<Option<UnlockSessionOutcome>> {
    let Some(req_id) = frame.req_id.as_deref().filter(|s| !s.is_empty()) else {
        return Err(Error::new(
            Failure::Unavailable,
            "guardian unlock bridge sent `guardian_request` without `req_id`",
        ));
    };
    let Some(path) = frame.path.as_deref().filter(|s| !s.is_empty()) else {
        return Err(Error::new(
            Failure::Unavailable,
            "guardian unlock bridge sent `guardian_request` without `path`",
        ));
    };
    let b64 = frame.body_b64.as_deref().unwrap_or_default();
    let Ok(req_body) = Base64::decode_vec(b64) else {
        return Err(Error::new(
            Failure::Unavailable,
            "guardian unlock bridge sent invalid base64 `body_b64`",
        ));
    };
    if req_body.len() > GUARDIAN_MAX_REQUEST_BYTES {
        send_guardian_response(ws, vm_id, req_id, 413, b"guardian-request-too-large")?;
        return Ok(None);
    }

    let (status, resp_body, event) = engine.handle_request(Some(vm_id), path, &req_body);
    debug_assert!(resp_body.len() <= GUARDIAN_MAX_RESPONSE_BYTES);
    send_guardian_response(ws, vm_id, req_id, status, &resp_body)?;

    match event {
        Some(GuardianEvent::Denied { reason, detail, .. }) => {
            send_close_best_effort(ws);
            Err(Error::new(
                Failure::Validation,
                format!(
                    "refused to release disk key for `{vm_id}` (`{}`): `{detail}`",
                    reason.as_wire()
                ),
            )
            .with_hint(if reason == super::state::GuardianDenyReason::AwaitingApproval {
                format!(
                    "if this VM's volume was intentionally wiped or replaced, authorize a one-time \
                     blank-disk format with `hippius compute seal approve-reinit {vm_id} --yes`"
                )
            } else {
                "verify the VM's measured boot recipe and AMD SEV-SNP attestation state before \
                 retrying"
                    .to_owned()
            }))
        }
        Some(GuardianEvent::UpgradeAwaitingApproval { .. }) => {
            send_close_best_effort(ws);
            Err(upgrade_awaiting_approval(vm_id))
        }
        Some(GuardianEvent::Released {
            key_mode,
            share_c_version,
            product,
            chip_id_hex,
            measurement_hex,
            ..
        }) => {
            if key_mode == KeyMode::Split {
                return Ok(Some(UnlockSessionOutcome {
                    vm_id: vm_id.to_owned(),
                    unlocked: true,
                    key_mode,
                    share_c_version,
                    volume_stamp: None,
                    product: product.label().to_owned(),
                    chip_id: chip_id_hex,
                    measurement: measurement_hex,
                }));
            }
            *released = Some(PendingRelease {
                key_mode,
                share_c_version,
                product,
                chip_id_hex,
                measurement_hex,
            });
            Ok(None)
        }
        Some(GuardianEvent::StampConfirmed {
            volume_stamp,
            share_c_version,
            last_product,
            last_chip_id,
            last_measurement,
            ..
        }) => Ok(Some(outcome_from_stamp_confirmed(
            vm_id,
            volume_stamp,
            share_c_version,
            (last_product, last_chip_id, last_measurement),
            released.take(),
        ))),
        None => Ok(None),
    }
}

/// The refusal of a boot whose kernel or initrd differs from the pin, naming the command that
/// reviews and approves the change.
fn upgrade_awaiting_approval(vm_id: &str) -> Error {
    Error::new(
        Failure::Validation,
        format!(
            "refused to release disk key for `{vm_id}` (`release-not-pinned`): its attested kernel \
             or initrd differs from the digests pinned on its first unlock"
        ),
    )
    .with_hint(format!(
        "if the provider upgraded this VM's kernel or initrd, review the old and new digests and \
         approve them with `hippius compute seal approve-upgrade {vm_id}`"
    ))
}

fn outcome_from_stamp_confirmed(
    vm_id: &str,
    volume_stamp: u64,
    share_c_version: u32,
    (last_product, last_chip_id, last_measurement): (
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    released: Option<PendingRelease>,
) -> UnlockSessionOutcome {
    if let Some(rel) = released {
        UnlockSessionOutcome {
            vm_id: vm_id.to_owned(),
            unlocked: true,
            key_mode: rel.key_mode,
            share_c_version: rel.share_c_version,
            volume_stamp: Some(volume_stamp),
            product: rel.product.label().to_owned(),
            chip_id: rel.chip_id_hex,
            measurement: rel.measurement_hex,
        }
    } else {
        UnlockSessionOutcome {
            vm_id: vm_id.to_owned(),
            unlocked: true,
            key_mode: KeyMode::Customer,
            share_c_version,
            volume_stamp: Some(volume_stamp),
            product: last_product.unwrap_or_default(),
            chip_id: last_chip_id.unwrap_or_default(),
            measurement: last_measurement.unwrap_or_default(),
        }
    }
}

fn send_guardian_response(
    ws: &mut WsByteStream,
    vm_id: &str,
    req_id: &str,
    status: u16,
    body: &[u8],
) -> Result<()> {
    let msg = OutgoingGuardianResponse {
        kind: "guardian_response",
        req_id,
        status,
        body_b64: Base64::encode_string(body),
    };
    let json = serde_json::to_vec(&msg).expect("OutgoingGuardianResponse serializes to JSON");
    ws_io(ws.write_masked_frame(OPCODE_TEXT, &json), vm_id)
}

fn ws_io(res: io::Result<()>, vm_id: &str) -> Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(e) => Err(map_ws_io_err(&e, vm_id)),
    }
}

fn send_close_best_effort(ws: &mut WsByteStream) {
    drop(ws.write_masked_frame(OPCODE_CLOSE, &[]));
}

fn map_ws_io_err(err: &io::Error, vm_id: &str) -> Error {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        Error::new(
            Failure::Timeout,
            format!("timed out waiting for the VM `{vm_id}` to complete guardian unlock ({IO_TIMED_OUT})"),
        )
        .with_hint(format!(
            "check `hippius compute vms get {vm_id}` to verify the VM is booting in \
             `awaiting_guardian`, then re-run `hippius compute vms unlock {vm_id}`"
        ))
    } else {
        Error::new(
            Failure::Unavailable,
            format!("guardian unlock WebSocket error for `{vm_id}`: `{err}`"),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use sha2::{Digest as _, Sha384};

    use super::*;
    use crate::app_verify::amd::tests::SyntheticAmd;
    use crate::app_verify::digest::tests::synthetic_ovmf;
    use crate::app_verify::digest::{DigestInputs, VcpuModel, launch_digest};
    use crate::error::Code;
    use crate::sandbox::compute_ws_accept;
    use crate::seal::grammar::{GuardianBinding, GuardianEndpoint, encode_guardian_ep_token};
    use crate::seal::hpke::derive_x25519_keypair;
    use crate::seal::protocol::{
        GUARDIAN_NONCE_PATH, GUARDIAN_RELEASE_PATH, GUARDIAN_STAMP_CONFIRM_PATH,
        GuardianEngineConfig, GuardianNonceRequest, GuardianNonceResponse, GuardianReleaseRequest,
        GuardianStampConfirm, LaunchRecipe, guardian_report_data, open_guardian_reply,
        verify_stamp_ack,
    };
    use crate::seal::vault::UnlockedSealVault;

    fn accept_ws(listener: &TcpListener) -> TcpStream {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0_u8; 2048];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut tmp).unwrap();
            buf.extend_from_slice(&tmp[..n]);
        }
        let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&buf[..end]).unwrap();
        let key = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim())
            })
            .unwrap();
        let accept = compute_ws_accept(key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).unwrap();
        sock
    }

    fn write_server_frame(sock: &mut TcpStream, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | opcode];
        let len = payload.len();
        if len <= 125 {
            frame.push(u8::try_from(len).unwrap());
        } else if let Ok(len16) = u16::try_from(len) {
            frame.push(126);
            frame.extend_from_slice(&len16.to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        sock.write_all(&frame).unwrap();
    }

    fn read_client_frame(sock: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0_u8; 2];
        sock.read_exact(&mut hdr).unwrap();
        let opcode = hdr[0] & 0x0f;
        assert_ne!(hdr[1] & 0x80, 0, "client frames must be masked");
        let len7 = (hdr[1] & 0x7f) as usize;
        let len = if len7 <= 125 {
            len7
        } else {
            assert_eq!(len7, 126);
            let mut ext = [0_u8; 2];
            sock.read_exact(&mut ext).unwrap();
            u16::from_be_bytes(ext) as usize
        };
        let mut mask = [0_u8; 4];
        sock.read_exact(&mut mask).unwrap();
        let mut payload = vec![0_u8; len];
        sock.read_exact(&mut payload).unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        (opcode, payload)
    }

    struct WsFixture {
        vault: UnlockedSealVault,
        ovmf: Vec<u8>,
        ovmf_sha384: [u8; 48],
        amd_roots: crate::app_verify::amd::TrustRoots,
        state_path: std::path::PathBuf,
        cmd_m2: String,
    }

    impl WsFixture {
        fn engine(&self) -> LocalGuardianEngine<'_> {
            self.engine_with_roots(self.amd_roots.clone())
        }

        fn engine_with_roots(
            &self,
            roots: crate::app_verify::amd::TrustRoots,
        ) -> LocalGuardianEngine<'_> {
            LocalGuardianEngine::new(
                &self.vault,
                GuardianEngineConfig {
                    state_path: self.state_path.clone(),
                    cache_dir: None,
                    ovmf_override: Some(self.ovmf.clone()),
                    pinned_ovmfs: Vec::new(),
                    roots,
                    kds_base_url: "http://127.0.0.1:9".to_owned(),
                    fetch_timeout: Duration::from_secs(1),
                },
            )
        }
    }

    fn ws_target<'a>(ws_url: &'a str, api_origin: &'a str, vm_id: &'a str) -> WsUnlockTarget<'a> {
        WsUnlockTarget {
            ws_url,
            ticket: "tkt",
            api_origin_url: api_origin,
            vm_id,
        }
    }

    #[test]
    fn a_changed_kernel_is_a_validation_error_naming_approve_upgrade() {
        let err = upgrade_awaiting_approval("vm-1a2b");
        assert_eq!(err.code(), Code::Validation);
        assert!(err.message().contains("release-not-pinned"), "{err:?}");
        let hint = err.hint().expect("a hint");
        assert!(
            hint.contains("hippius compute seal approve-upgrade vm-1a2b"),
            "{hint}"
        );
    }

    #[test]
    fn ws_unlock_session_completes_customer_and_split_flows_and_handles_errors() {
        let dir = std::env::temp_dir().join(format!("hippius-seal-ws-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let state_path = crate::seal::state::default_state_path(Some(dir.clone())).unwrap();

        let vault = UnlockedSealVault::from_master_seed([0x33; 32]);
        let pk_hex = vault.guardian_pubkey_hex();
        let amd = SyntheticAmd::new(Product::Genoa);
        let ovmf = synthetic_ovmf(0xffff_e000, 0x0080_4100, &[]);
        let ovmf_sha384: [u8; 48] = Sha384::digest(&ovmf).into();
        let ep_tok =
            encode_guardian_ep_token(&GuardianEndpoint::parse("100.64.0.10:7443").unwrap());
        let root_hex = "a1".repeat(32);
        let cmd_m2 = format!(
            "ro quiet console=ttyS0,115200 panic=1 ds=nocloud dm-verity.root={root_hex} \
             boot=hippius-golden systemd.import_credentials=no \
             hippius.lifecycle_key_path=/run/hippius/lifecycle.key \
             hippius.vm_id=vm-m2 hippius.key_mode=customer hippius.guardian_pk={pk_hex} \
             hippius.guardian_ep={ep_tok}"
        );
        let fx = WsFixture {
            vault,
            ovmf,
            ovmf_sha384,
            amd_roots: amd.roots.clone(),
            state_path,
            cmd_m2,
        };

        exercise_ws_customer_flow(&fx, amd);
        exercise_ws_split_flow(&fx);
        exercise_ws_denial_flows(&fx);
        exercise_ws_frame_errors(&fx);

        drop(std::fs::remove_dir_all(&dir));
    }

    fn exercise_ws_customer_flow(fx: &WsFixture, amd: SyntheticAmd) {
        let bind_m2 = GuardianBinding::from_cmdline(&fx.cmd_m2).unwrap().unwrap();
        let meas_m2 = launch_digest(&DigestInputs {
            ovmf: &fx.ovmf,
            kernel_sha256: [0x11; 32],
            initrd_sha256: [0x22; 32],
            cmdline: &fx.cmd_m2,
            vcpus: 1,
            vcpu_model: VcpuModel::Genoa,
            guest_features: 1,
        })
        .unwrap();
        let vcek_m2 = amd.vcek_der.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pk_bytes = fx.vault.guardian_pubkey_bytes();
        let cmd_m2_srv = fx.cmd_m2.clone();
        let ovmf_sha384 = fx.ovmf_sha384;

        let server_thread = std::thread::spawn(move || {
            let mut sock = accept_ws(&listener);
            serve_m2_ws_guest(
                &mut sock,
                (&amd, &vcek_m2, meas_m2, ovmf_sha384),
                (&cmd_m2_srv, &bind_m2, &pk_bytes),
            )
        });

        let mut engine = fx.engine();
        let ws_url = format!("ws://127.0.0.1:{port}/ws/compute/vms/vm-m2/unlock/");
        let api_origin = format!("http://127.0.0.1:{port}");
        let outcome = run_unlock_ws_session(
            ws_target(&ws_url, &api_origin, "vm-m2"),
            Instant::now() + Duration::from_secs(5),
            &mut engine,
        )
        .unwrap();
        let sc_retry = server_thread.join().unwrap();
        assert!(outcome.unlocked);
        assert_eq!(outcome.volume_stamp, Some(1));
        assert_eq!(outcome.share_c_version, 1);

        // Idempotent `/v1/guardian/stamp/confirm` on a fresh reconnected WebSocket session (where
        // `released` is `None` because the prior ack was lost in transit) succeeds cleanly without
        // panicking and returns the persisted outcome metadata.
        let retry_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let retry_port = retry_listener.local_addr().unwrap().port();
        let pk_retry = fx.vault.guardian_pubkey_bytes();
        let retry_thread = std::thread::spawn(move || {
            let mut sock = accept_ws(&retry_listener);
            write_server_frame(
                &mut sock,
                OPCODE_TEXT,
                br#"{"type":"ready","vm_id":"vm-m2"}"#,
            );
            let f_retry = serde_json::json!({
                "type": "guardian_request",
                "req_id": "r-reconn",
                "path": GUARDIAN_STAMP_CONFIRM_PATH,
                "body_b64": Base64::encode_string(&sc_retry.to_cbor()),
            });
            write_server_frame(
                &mut sock,
                OPCODE_TEXT,
                &serde_json::to_vec(&f_retry).unwrap(),
            );
            let r_json: serde_json::Value =
                serde_json::from_slice(&read_client_frame(&mut sock).1).unwrap();
            assert_eq!(r_json["status"], 200);
            let ack_raw = Base64::decode_vec(r_json["body_b64"].as_str().unwrap()).unwrap();
            verify_stamp_ack(&ack_raw, &pk_retry, &sc_retry).unwrap();
        });
        let retry_ws = format!("ws://127.0.0.1:{retry_port}/ws/compute/vms/vm-m2/unlock/");
        let retry_api = format!("http://127.0.0.1:{retry_port}");
        let retry_outcome = run_unlock_ws_session(
            ws_target(&retry_ws, &retry_api, "vm-m2"),
            Instant::now() + Duration::from_secs(5),
            &mut engine,
        )
        .unwrap();
        retry_thread.join().unwrap();
        assert_eq!(retry_outcome, outcome);
    }

    fn serve_m2_ws_guest(
        sock: &mut TcpStream,
        (amd, vcek_m2, meas_m2, ovmf_sha384): (&SyntheticAmd, &[u8], [u8; 48], [u8; 48]),
        (cmd_m2_srv, bind_m2, pk_bytes): (&str, &GuardianBinding, &[u8; 32]),
    ) -> GuardianStampConfirm {
        write_server_frame(sock, OPCODE_TEXT, br#"{"type":"ready","vm_id":"vm-m2"}"#);
        write_server_frame(sock, OPCODE_PING, b"hb");
        let (op_pong, pong) = read_client_frame(sock);
        assert_eq!((op_pong, pong.as_slice()), (OPCODE_PONG, b"hb".as_slice()));
        write_server_frame(sock, OPCODE_PONG, b"");
        write_server_frame(sock, OPCODE_TEXT, br#"{"type":"pong"}"#);

        let big_b64 = Base64::encode_string(&vec![0_u8; GUARDIAN_MAX_REQUEST_BYTES + 1]);
        let big_req = format!(
            r#"{{"type":"guardian_request","req_id":"r0","path":"/v1/guardian/nonce","body_b64":"{big_b64}"}}"#
        );
        write_server_frame(sock, OPCODE_TEXT, big_req.as_bytes());
        let r0_json: serde_json::Value =
            serde_json::from_slice(&read_client_frame(sock).1).unwrap();
        assert_eq!(r0_json["status"], 413);

        let nreq = GuardianNonceRequest {
            v: 1,
            vm_id: "vm-m2".to_owned(),
        }
        .to_cbor();
        let f1 = serde_json::json!({
            "type": "guardian_request", "req_id": "r1",
            "path": GUARDIAN_NONCE_PATH, "body_b64": Base64::encode_string(&nreq),
        });
        write_server_frame(sock, OPCODE_TEXT, &serde_json::to_vec(&f1).unwrap());
        let r1_json: serde_json::Value =
            serde_json::from_slice(&read_client_frame(sock).1).unwrap();
        let nresp = GuardianNonceResponse::from_cbor(
            &Base64::decode_vec(r1_json["body_b64"].as_str().unwrap()).unwrap(),
        )
        .unwrap();

        let (g_sk, g_pub) = derive_x25519_keypair(b"ws-guest-key");
        let rd = guardian_report_data(&nresp.nonce, "vm-m2", &g_pub, None).unwrap();
        let rel_req = GuardianReleaseRequest {
            v: 1,
            vm_id: "vm-m2".to_owned(),
            key_mode: KeyMode::Customer,
            nonce: nresp.nonce,
            snp_report: amd.sign_report(meas_m2, rd, 0x3_0000, 0),
            guest_pub: g_pub,
            vcek_chain: vcek_m2.to_vec(),
            launch_recipe: LaunchRecipe {
                ovmf_sha384,
                kernel_sha256: [0x11; 32],
                initrd_sha256: [0x22; 32],
                cmdline: cmd_m2_srv.to_owned(),
                vcpus: 1,
                vcpu_type: "EpycGenoa".to_owned(),
                guest_features: 1,
            },
            share_c_version: None,
        };
        let f2 = serde_json::json!({
            "type": "guardian_request", "req_id": "r2",
            "path": GUARDIAN_RELEASE_PATH, "body_b64": Base64::encode_string(&rel_req.to_cbor()),
        });
        write_server_frame(sock, OPCODE_TEXT, &serde_json::to_vec(&f2).unwrap());
        let r2_json: serde_json::Value =
            serde_json::from_slice(&read_client_frame(sock).1).unwrap();
        let rel_reply = Base64::decode_vec(r2_json["body_b64"].as_str().unwrap()).unwrap();
        let (_, tok) = open_guardian_reply(&rel_reply, bind_m2, &rel_req, &g_sk)
            .unwrap()
            .m2_stamp()
            .unwrap();
        let sc = GuardianStampConfirm {
            v: 1,
            vm_id: "vm-m2".to_owned(),
            target: 1,
            token: tok,
        };
        let f3 = serde_json::json!({
            "type": "guardian_request", "req_id": "r3",
            "path": GUARDIAN_STAMP_CONFIRM_PATH, "body_b64": Base64::encode_string(&sc.to_cbor()),
        });
        write_server_frame(sock, OPCODE_TEXT, &serde_json::to_vec(&f3).unwrap());
        let r3_json: serde_json::Value =
            serde_json::from_slice(&read_client_frame(sock).1).unwrap();
        let ack_raw = Base64::decode_vec(r3_json["body_b64"].as_str().unwrap()).unwrap();
        verify_stamp_ack(&ack_raw, pk_bytes, &sc).unwrap();
        sc
    }

    fn exercise_ws_split_flow(fx: &WsFixture) {
        let amd = SyntheticAmd::new(Product::Genoa);
        let pk_hex = fx.vault.guardian_pubkey_hex();
        let ep_tok =
            encode_guardian_ep_token(&GuardianEndpoint::parse("100.64.0.10:7443").unwrap());
        let root_hex = "a1".repeat(32);
        let cmd_split = format!(
            "ro quiet console=ttyS0,115200 panic=1 ds=nocloud dm-verity.root={root_hex} \
             boot=hippius-golden systemd.import_credentials=no \
             hippius.lifecycle_key_path=/run/hippius/lifecycle.key \
             hippius.vm_id=vm-sp hippius.key_mode=split hippius.guardian_pk={pk_hex} \
             hippius.guardian_ep={ep_tok}"
        );
        let meas_sp = launch_digest(&DigestInputs {
            ovmf: &fx.ovmf,
            kernel_sha256: [0x11; 32],
            initrd_sha256: [0x22; 32],
            cmdline: &cmd_split,
            vcpus: 1,
            vcpu_model: VcpuModel::Genoa,
            guest_features: 1,
        })
        .unwrap();
        let vcek_sp = amd.vcek_der.clone();
        let amd_sp_roots = amd.roots.clone();
        let listener_sp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_sp = listener_sp.local_addr().unwrap().port();
        let ovmf_sha384 = fx.ovmf_sha384;
        let t_sp = std::thread::spawn(move || {
            let mut sock = accept_ws(&listener_sp);
            write_server_frame(
                &mut sock,
                OPCODE_TEXT,
                br#"{"type":"ready","vm_id":"vm-sp"}"#,
            );
            let nreq = GuardianNonceRequest {
                v: 1,
                vm_id: "vm-sp".to_owned(),
            }
            .to_cbor();
            let f1 = serde_json::json!({
                "type": "guardian_request", "req_id": "s1",
                "path": GUARDIAN_NONCE_PATH, "body_b64": Base64::encode_string(&nreq),
            });
            write_server_frame(&mut sock, OPCODE_TEXT, &serde_json::to_vec(&f1).unwrap());
            let r1_j: serde_json::Value =
                serde_json::from_slice(&read_client_frame(&mut sock).1).unwrap();
            let n = GuardianNonceResponse::from_cbor(
                &Base64::decode_vec(r1_j["body_b64"].as_str().unwrap()).unwrap(),
            )
            .unwrap()
            .nonce;
            let (_, g_pub) = derive_x25519_keypair(b"sp-guest");
            let rd = guardian_report_data(&n, "vm-sp", &g_pub, None).unwrap();
            let rel = GuardianReleaseRequest {
                v: 1,
                vm_id: "vm-sp".to_owned(),
                key_mode: KeyMode::Split,
                nonce: n,
                snp_report: amd.sign_report(meas_sp, rd, 0x3_0000, 0),
                guest_pub: g_pub,
                vcek_chain: vcek_sp,
                launch_recipe: LaunchRecipe {
                    ovmf_sha384,
                    kernel_sha256: [0x11; 32],
                    initrd_sha256: [0x22; 32],
                    cmdline: cmd_split,
                    vcpus: 1,
                    vcpu_type: "EpycGenoa".to_owned(),
                    guest_features: 1,
                },
                share_c_version: None,
            };
            let f2 = serde_json::json!({
                "type": "guardian_request", "req_id": "s2",
                "path": GUARDIAN_RELEASE_PATH, "body_b64": Base64::encode_string(&rel.to_cbor()),
            });
            write_server_frame(&mut sock, OPCODE_TEXT, &serde_json::to_vec(&f2).unwrap());
            let _ = read_client_frame(&mut sock);
        });
        let mut eng_sp = fx.engine_with_roots(amd_sp_roots);
        let (ws_u, api_u) = (
            format!("ws://127.0.0.1:{port_sp}/ws"),
            format!("http://127.0.0.1:{port_sp}"),
        );
        let sp_out = run_unlock_ws_session(
            ws_target(&ws_u, &api_u, "vm-sp"),
            Instant::now() + Duration::from_secs(5),
            &mut eng_sp,
        )
        .unwrap();
        t_sp.join().unwrap();
        assert_eq!(sp_out.volume_stamp, None);
    }

    fn exercise_ws_denial_flows(fx: &WsFixture) {
        for use_valid_nonce in [false, true] {
            let l_den = TcpListener::bind("127.0.0.1:0").unwrap();
            let p_den = l_den.local_addr().unwrap().port();
            let cmd_cl = fx.cmd_m2.clone();
            let ovmf_cl = fx.ovmf.clone();
            let ovmf_sha384 = fx.ovmf_sha384;
            let amd_d = SyntheticAmd::new(Product::Genoa);
            let roots_d = amd_d.roots.clone();
            let t_den = std::thread::spawn(move || {
                let mut sock = accept_ws(&l_den);
                write_server_frame(
                    &mut sock,
                    OPCODE_TEXT,
                    br#"{"type":"ready","vm_id":"vm-m2"}"#,
                );
                let nonce = if use_valid_nonce {
                    let nreq = GuardianNonceRequest {
                        v: 1,
                        vm_id: "vm-m2".to_owned(),
                    }
                    .to_cbor();
                    let fn1 = serde_json::json!({
                        "type": "guardian_request", "req_id": "dn1",
                        "path": GUARDIAN_NONCE_PATH, "body_b64": Base64::encode_string(&nreq),
                    });
                    write_server_frame(&mut sock, OPCODE_TEXT, &serde_json::to_vec(&fn1).unwrap());
                    let r1_j: serde_json::Value =
                        serde_json::from_slice(&read_client_frame(&mut sock).1).unwrap();
                    GuardianNonceResponse::from_cbor(
                        &Base64::decode_vec(r1_j["body_b64"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap()
                    .nonce
                } else {
                    [0xab; 32]
                };
                let meas = launch_digest(&DigestInputs {
                    ovmf: &ovmf_cl,
                    kernel_sha256: [0x11; 32],
                    initrd_sha256: [0x22; 32],
                    cmdline: &cmd_cl,
                    vcpus: 1,
                    vcpu_model: VcpuModel::Genoa,
                    guest_features: 1,
                })
                .unwrap();
                let (_, g_pub) = derive_x25519_keypair(b"den-guest");
                let rd = guardian_report_data(&nonce, "vm-m2", &g_pub, None).unwrap();
                let rel = GuardianReleaseRequest {
                    v: 1,
                    vm_id: "vm-m2".to_owned(),
                    key_mode: KeyMode::Customer,
                    nonce,
                    snp_report: amd_d.sign_report(meas, rd, 0x3_0000, 0),
                    guest_pub: g_pub,
                    vcek_chain: amd_d.vcek_der.clone(),
                    launch_recipe: LaunchRecipe {
                        ovmf_sha384,
                        kernel_sha256: [0x11; 32],
                        initrd_sha256: [0x22; 32],
                        cmdline: cmd_cl,
                        vcpus: 1,
                        vcpu_type: "EpycGenoa".to_owned(),
                        guest_features: 1,
                    },
                    share_c_version: None,
                };
                let f2 = serde_json::json!({
                    "type": "guardian_request", "req_id": "dn2",
                    "path": GUARDIAN_RELEASE_PATH, "body_b64": Base64::encode_string(&rel.to_cbor()),
                });
                write_server_frame(&mut sock, OPCODE_TEXT, &serde_json::to_vec(&f2).unwrap());
                let _ = read_client_frame(&mut sock);
            });
            let mut eng_d = LocalGuardianEngine::new(
                &fx.vault,
                GuardianEngineConfig {
                    state_path: fx.state_path.clone(),
                    cache_dir: None,
                    ovmf_override: Some(fx.ovmf.clone()),
                    pinned_ovmfs: Vec::new(),
                    roots: roots_d,
                    kds_base_url: "http://127.0.0.1:9".to_owned(),
                    fetch_timeout: Duration::from_secs(1),
                },
            );
            let ws_u = format!("ws://127.0.0.1:{p_den}/ws");
            let api_u = format!("http://127.0.0.1:{p_den}");
            let err = run_unlock_ws_session(
                ws_target(&ws_u, &api_u, "vm-m2"),
                Instant::now() + Duration::from_secs(5),
                &mut eng_d,
            )
            .unwrap_err();
            t_den.join().unwrap();
            assert_eq!(err.code(), Code::Validation);
        }
    }

    fn exercise_ws_frame_errors(fx: &WsFixture) {
        type FrameCase = (u8, &'static [u8], bool);
        let cases: &[FrameCase] = &[
            (OPCODE_CLOSE, b"", false),
            (0x02, b"bin", false),
            (OPCODE_TEXT, b"{not-json", false),
            (OPCODE_TEXT, br#"{"type":"error","code":"revoked"}"#, false),
            (OPCODE_TEXT, br#"{"type":"closed"}"#, false),
            (OPCODE_TEXT, br#"{"type":"weird"}"#, false),
            (OPCODE_TEXT, br#"{"type":"guardian_request"}"#, false),
            (
                OPCODE_TEXT,
                br#"{"type":"guardian_request","req_id":"1"}"#,
                false,
            ),
            (
                OPCODE_TEXT,
                br#"{"type":"guardian_request","req_id":"1","path":"/v1/guardian/nonce","body_b64":"!!!"}"#,
                false,
            ),
            (OPCODE_TEXT, b"", true),
        ];
        for &(op, data, eof_immediately) in cases {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let p = l.local_addr().unwrap().port();
            let h = std::thread::spawn(move || {
                let mut s = accept_ws(&l);
                write_server_frame(&mut s, OPCODE_TEXT, br#"{"type":"ready"}"#);
                if !eof_immediately {
                    write_server_frame(&mut s, op, data);
                }
            });
            let mut eng = fx.engine();
            let ws_u = format!("ws://127.0.0.1:{p}/ws");
            let api_u = format!("http://127.0.0.1:{p}");
            assert!(
                run_unlock_ws_session(
                    ws_target(&ws_u, &api_u, "vm-m2"),
                    Instant::now() + Duration::from_secs(3),
                    &mut eng,
                )
                .is_err()
            );
            h.join().unwrap();
        }
        let io_to = io::Error::new(io::ErrorKind::TimedOut, "timed out");
        assert_eq!(map_ws_io_err(&io_to, "vm-m2").code(), Code::Timeout);
        let io_other = io::Error::other("reset");
        assert_eq!(
            ws_io(Err(io_other), "vm-m2").unwrap_err().code(),
            Code::Unavailable
        );

        // Origin mismatch fails connect_for_api before reading any frame.
        let mut eng = fx.engine();
        assert!(
            run_unlock_ws_session(
                ws_target("ws://127.0.0.1:9/ws", "https://api.hippius.com", "vm-m2"),
                Instant::now() + Duration::from_secs(1),
                &mut eng,
            )
            .is_err()
        );

        // Silent peer past deadline triggers read timeout error path.
        let l_to = TcpListener::bind("127.0.0.1:0").unwrap();
        let p_to = l_to.local_addr().unwrap().port();
        let h_to = std::thread::spawn(move || {
            let mut s = accept_ws(&l_to);
            write_server_frame(&mut s, OPCODE_TEXT, br#"{"type":"ready"}"#);
            std::thread::sleep(Duration::from_millis(250));
        });
        let ws_u = format!("ws://127.0.0.1:{p_to}/ws");
        let api_u = format!("http://127.0.0.1:{p_to}");
        assert_eq!(
            run_unlock_ws_session(
                ws_target(&ws_u, &api_u, "vm-m2"),
                Instant::now() + Duration::from_millis(80),
                &mut eng,
            )
            .unwrap_err()
            .code(),
            Code::Timeout
        );
        h_to.join().unwrap();
    }
}
