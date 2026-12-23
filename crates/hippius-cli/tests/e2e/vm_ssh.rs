//! End-to-end tests for zero-install `hippius compute vms ssh` and `hippius compute vms ssh-proxy`.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;

use hippius::routes::compute;
use hippius::sandbox::compute_ws_accept;
use serde_json::json;

use crate::common::{Hippius, Home, Reply, Server, TOKEN, route_each_of, route_of};

fn encode_ws_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    if payload.len() <= 125 {
        out.push(u8::try_from(payload.len()).expect("<= 125"));
    } else {
        out.push(126);
        let len16 = u16::try_from(payload.len()).expect("<= 65535");
        out.extend_from_slice(&len16.to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn read_ws_client_frame(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0_u8; 2];
    sock.read_exact(&mut hdr).ok()?;
    let opcode = hdr[0] & 0x0f;
    let len7 = (hdr[1] & 0x7f) as usize;
    let len = if len7 <= 125 {
        len7
    } else {
        let mut ext = [0_u8; 2];
        sock.read_exact(&mut ext).ok()?;
        u16::from_be_bytes(ext) as usize
    };
    let mut mask = [0_u8; 4];
    sock.read_exact(&mut mask).ok()?;
    let mut payload = vec![0_u8; len];
    sock.read_exact(&mut payload).ok()?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    Some((opcode, payload))
}

fn upgrade_ws(sock: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 2048];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = sock.read(&mut tmp).expect("read ws upgrade");
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..end])
        .expect("utf8 head")
        .to_owned();
    let key = head
        .lines()
        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        .expect("sec-websocket-key")
        .trim();
    let accept = compute_ws_accept(key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    sock.write_all(resp.as_bytes()).expect("write 101");
    head
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers ssh-proxy dry-run, bidirectional WS pumping, vm_id binding, and unavailable WS dial"
)]
fn ssh_proxy_dry_runs_pumps_bidirectional_bytes_and_strictly_binds_vm_id() {
    let home = Home::new();
    let empty_srv = Server::start(vec![]);

    let dry = Hippius::against(&home, &empty_srv)
        .run(&["--dry-run", "compute", "vms", "ssh-proxy", "vm-1a2b"])
        .ok();
    assert_eq!(dry["confirmation"], false);
    assert_eq!(dry["requests"].as_array().expect("reqs").len(), 1);
    assert!(
        dry["requests"][0]["url"]
            .as_str()
            .expect("url")
            .ends_with("/api/compute/vms/vm-1a2b/ssh-ticket/")
    );

    let ws_listener = TcpListener::bind("127.0.0.1:0").expect("bind ws");
    let ws_port = ws_listener.local_addr().expect("addr").port();
    let ws_thread = std::thread::spawn(move || {
        let (mut sock, _) = ws_listener.accept().expect("accept ws");
        let head = upgrade_ws(&mut sock);
        assert!(head.contains("?ticket=tkt_live_proxy_1 "));
        sock.write_all(&encode_ws_server_frame(0x02, b"SSH-2.0-OpenSSH_9.6\r\n"))
            .expect("write server banner");
        let mut client_bytes = Vec::new();
        while client_bytes != b"SSH-2.0-client\r\n" {
            let (op, payload) = read_ws_client_frame(&mut sock).expect("read client frame");
            if op == 0x02 {
                client_bytes.extend_from_slice(&payload);
            }
        }
        sock.write_all(&encode_ws_server_frame(0x02, b"PONG-PAYLOAD"))
            .expect("write reply");
        sock.write_all(&encode_ws_server_frame(0x08, &[0x03, 0xe8]))
            .expect("write close");
    });

    let srv = Server::start(vec![route_of(
        &compute::VM_SSH_TICKET,
        [&"vm-1a2b"],
        Reply::json(
            200,
            &json!({
                "ticket": "tkt_live_proxy_1",
                "ws_url": format!("ws://127.0.0.1:{ws_port}/ws/compute/vms/vm-1a2b/terminal/"),
                "vm_id": "vm-1a2b",
                "default_user": "ubuntu",
                "host_key_fingerprint": null,
                "expires_in": 60,
            })
            .to_string(),
        ),
    )]);
    let proxy_run = Hippius::against(&home, &srv)
        .stdin(b"SSH-2.0-client\r\n")
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"]);
    assert_eq!(proxy_run.code(), Some(0), "{}", proxy_run.stderr());
    assert_eq!(proxy_run.stdout(), "SSH-2.0-OpenSSH_9.6\r\nPONG-PAYLOAD");
    ws_thread.join().expect("join ws thread");

    // Malformed ticket body, empty `vm_id`, and mismatched `vm_id` all fail closed.
    let srv_bad = Server::start(vec![route_each_of(
        &compute::VM_SSH_TICKET,
        [&"vm-1a2b"],
        vec![
            Reply::json(200, "{}"),
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_empty_vm",
                    "ws_url": format!("ws://127.0.0.1:{ws_port}/ws/compute/vms/vm-1a2b/terminal/"),
                    "vm_id": "",
                    "expires_in": 60,
                })
                .to_string(),
            ),
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_other",
                    "ws_url": format!("ws://127.0.0.1:{ws_port}/ws/compute/vms/vm-other/terminal/"),
                    "vm_id": "vm-other",
                    "expires_in": 60,
                })
                .to_string(),
            ),
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_dead_ws",
                    "ws_url": "ws://127.0.0.1:9/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "expires_in": 60,
                })
                .to_string(),
            ),
        ],
    )]);
    Hippius::against(&home, &srv_bad)
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"])
        .fails(1, "internal");
    Hippius::against(&home, &srv_bad)
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"])
        .fails(1, "validation");
    Hippius::against(&home, &srv_bad)
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"])
        .fails(1, "validation");
    Hippius::against(&home, &srv_bad)
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"])
        .fails(1, "unavailable");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers ProxyCommand, HashKnownHosts=no, pre-auth SHA256 KEX probe, and vm_ssh secret-store refusal"
)]
fn vms_ssh_enforces_pre_auth_sha256_kex_probe_hash_known_hosts_no_and_secret_store_protection() {
    let home = Home::new();
    let id_file = home.file("custom_id", b"-----BEGIN OPENSSH PRIVATE KEY-----\nx\n");
    let argv_out = home.path().join("ssh_argv.log");
    let mock_ssh = home.file(
        "mock_ssh.sh",
        format!(
            "#!/bin/sh\n\
             is_probe=0\n\
             kh=\"\"\n\
             for a in \"$@\"; do\n\
               case \"$a\" in\n\
                 -N) is_probe=1 ;;\n\
                 UserKnownHostsFile=*) kh=\"${{a#UserKnownHostsFile=}}\"; kh=\"${{kh#\\\"}}\"; kh=\"${{kh%\\\"}}\" ;;\n\
               esac\n\
             done\n\
             if [ \"$is_probe\" = \"1\" ]; then\n\
               printf '===PROBE===\\n' >> '{log}'\n\
               printf '%s\\n' \"$@\" >> '{log}'\n\
               if [ -n \"${{MOCK_PROBE_KEY:-}}\" ] && [ -n \"$kh\" ]; then\n\
                 printf '%s\\n' \"$MOCK_PROBE_KEY\" >> \"$kh\"\n\
               fi\n\
               exit 255\n\
             fi\n\
             printf '===REAL===\\n' >> '{log}'\n\
             printf '%s\\n' \"$@\" >> '{log}'\n\
             exit \"${{MOCK_SSH_EXIT:-0}}\"\n",
            log = argv_out.display()
        )
        .as_bytes(),
    );
    std::fs::set_permissions(&mock_ssh, std::fs::Permissions::from_mode(0o700))
        .expect("chmod mock ssh");

    let empty_srv = Server::start(vec![]);
    let dry = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "compute",
            "vms",
            "ssh",
            "vm-1a2b",
            "--identity-file",
            id_file.to_str().expect("utf8"),
        ])
        .ok();
    // Each connection mints its own single-use ticket: this run's read of the login user and
    // host key, the host-key probe's, and the session's.
    let reqs = dry["requests"].as_array().expect("reqs");
    assert_eq!(reqs.len(), 3, "{dry}");
    for req in reqs {
        assert!(
            req["url"]
                .as_str()
                .expect("url")
                .ends_with("/api/compute/vms/vm-1a2b/ssh-ticket/"),
            "{req}"
        );
    }

    let expected_sha = "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0";
    let srv = Server::start(vec![route_each_of(
        &compute::VM_SSH_TICKET,
        [&"vm-1a2b"],
        vec![
            // 1. Pre-auth SHA256 probe when known_hosts is empty, probe writes NOTHING -> fails closed before real ssh!
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_ssh_probe_empty",
                    "ws_url": "ws://127.0.0.1:19999/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "default_user": "ubuntu",
                    "host_key_fingerprint": expected_sha,
                    "expires_in": 60,
                })
                .to_string(),
            ),
            // 2. Pre-auth SHA256 probe writes matching key -> pins and runs real ssh with StrictHostKeyChecking=yes!
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_ssh_probe_ok",
                    "ws_url": "ws://127.0.0.1:19999/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "default_user": "ubuntu",
                    "host_key_fingerprint": expected_sha,
                    "expires_in": 60,
                })
                .to_string(),
            ),
            // 3. `ssh` itself fails (255): unavailable, after the pinned session started.
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_ssh_cmd_3",
                    "ws_url": "ws://127.0.0.1:19999/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "default_user": "ubuntu",
                    "host_key_fingerprint": "ssh-ed25519 YWJj server",
                    "expires_in": 60,
                })
                .to_string(),
            ),
            // 3b. The remote command fails (3): validation, with its status.
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_ssh_cmd_3b",
                    "ws_url": "ws://127.0.0.1:19999/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "default_user": "ubuntu",
                    "host_key_fingerprint": "ssh-ed25519 YWJj server",
                    "expires_in": 60,
                })
                .to_string(),
            ),
            // 4. Unsupported `host_key_fingerprint` format fails closed in `vms ssh`.
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_ssh_bad_fp",
                    "ws_url": "ws://127.0.0.1:19999/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "default_user": "ubuntu",
                    "host_key_fingerprint": "MD5:11:22:33",
                    "expires_in": 60,
                })
                .to_string(),
            ),
        ],
    )]);

    // 1. Empty probe fails closed BEFORE `===REAL===` is ever executed!
    Hippius::against(&home, &srv)
        .env("HIPPIUS_TEST_SSH_BIN", mock_ssh.to_str().expect("utf8"))
        .run(&["compute", "vms", "ssh", "vm-1a2b"])
        .fails(1, "validation");
    let after_empty_probe = std::fs::read_to_string(&argv_out).expect("read log");
    assert!(after_empty_probe.contains("===PROBE==="));
    assert!(!after_empty_probe.contains("===REAL==="));

    // 2. Matching probe pins host key and runs real ssh with StrictHostKeyChecking=yes and HashKnownHosts=no!
    drop(std::fs::remove_file(&argv_out));
    let run_ok = Hippius::against(&home, &srv)
        .env("HIPPIUS_TEST_SSH_BIN", mock_ssh.to_str().expect("utf8"))
        .env("MOCK_PROBE_KEY", "vm-1a2b ssh-ed25519 YWJj")
        .run(&[
            "compute",
            "vms",
            "ssh",
            "vm-1a2b",
            "--user",
            "admin",
            "--identity-file",
            id_file.to_str().expect("utf8"),
            "--port-forward",
            "8080:127.0.0.1:8000",
            "--",
            "uname",
            "-a",
        ]);
    assert_eq!(run_ok.code(), Some(0), "{}", run_ok.stderr());
    let recorded = std::fs::read_to_string(&argv_out).expect("read ssh argv");
    assert!(!recorded.contains(TOKEN), "{recorded}");
    assert!(!recorded.contains("tkt_ssh_probe_ok"), "{recorded}");
    assert!(recorded.contains("===PROBE==="), "{recorded}");
    assert!(recorded.contains("PubkeyAuthentication=no"), "{recorded}");
    assert!(recorded.contains("===REAL==="), "{recorded}");
    let real_part = recorded.split("===REAL===\n").nth(1).expect("real section");
    assert!(
        real_part.contains("HashKnownHosts=no")
            && real_part.contains("StrictHostKeyChecking=yes")
            && real_part.contains("'ssh-proxy' 'vm-1a2b'"),
        "{real_part}"
    );
    assert!(
        real_part.contains("-L\n8080:127.0.0.1:8000\n--\nvm-1a2b\nuname\n-a"),
        "{real_part}"
    );

    // 3. `ssh`'s own failure (255) is unavailable; the session ran, pinned to the API's key.
    drop(std::fs::remove_file(&argv_out));
    let own = Hippius::against(&home, &srv)
        .env("HIPPIUS_TEST_SSH_BIN", mock_ssh.to_str().expect("utf8"))
        .env("MOCK_SSH_EXIT", "255")
        .run(&["compute", "vms", "ssh", "vm-1a2b"])
        .fails(1, "unavailable");
    assert_eq!(own["side_effects"], "partial", "{own}");
    assert_eq!(own["details"]["exit_status"], 255, "{own}");
    let pinned = std::fs::read_to_string(&argv_out).expect("read ssh argv");
    let pinned_real = pinned.split("===REAL===\n").nth(1).expect("real ssh ran");
    assert!(!pinned.contains("===PROBE==="), "{pinned}");
    assert!(
        pinned_real.contains("StrictHostKeyChecking=yes"),
        "{pinned_real}"
    );
    let known_hosts = home.path().join(".config/hippius/vm_ssh/known_hosts");
    assert_eq!(
        std::fs::read_to_string(&known_hosts).expect("read known_hosts"),
        "vm-1a2b ssh-ed25519 YWJj\n"
    );

    // 3b. Any other status is the remote command's: validation, with the status. The old
    // `HIPPIUS_SSH_BIN` override is gone: the program it names never runs.
    drop(std::fs::remove_file(&argv_out));
    let old_ran = home.path().join("old_ssh_ran");
    let old_ssh = home.file(
        "old_ssh.sh",
        format!("#!/bin/sh\ntouch '{}'\n", old_ran.display()).as_bytes(),
    );
    std::fs::set_permissions(&old_ssh, std::fs::Permissions::from_mode(0o700))
        .expect("chmod old ssh");
    let remote = Hippius::against(&home, &srv)
        .env("HIPPIUS_TEST_SSH_BIN", mock_ssh.to_str().expect("utf8"))
        .env("HIPPIUS_SSH_BIN", old_ssh.to_str().expect("utf8"))
        .env("MOCK_SSH_EXIT", "3")
        .run(&["compute", "vms", "ssh", "vm-1a2b", "--", "false"])
        .fails(1, "validation");
    assert_eq!(remote["side_effects"], "partial", "{remote}");
    assert_eq!(remote["details"]["exit_status"], 3, "{remote}");
    let ran = std::fs::read_to_string(&argv_out).expect("read ssh argv");
    assert!(ran.contains("===REAL===\n"), "{ran}");
    assert!(ran.ends_with("--\nvm-1a2b\nfalse\n"), "{ran}");
    assert!(!old_ran.exists(), "HIPPIUS_SSH_BIN still runs");

    // 4. An unsupported fingerprint format fails closed.
    Hippius::against(&home, &srv)
        .env("HIPPIUS_TEST_SSH_BIN", mock_ssh.to_str().expect("utf8"))
        .run(&["compute", "vms", "ssh", "vm-1a2b"])
        .fails(1, "validation");

    // 5. `~/.config/hippius/vm_ssh/id_ed25519` is protected in `secret_store_paths()`:
    // `sandbox cp` refuses uploading it, while `vms ssh --dry-run` accepts it as `--identity-file`.
    let default_vm_key = home.path().join(".config/hippius/vm_ssh/id_ed25519");
    std::fs::write(
        &default_vm_key,
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nvm\n",
    )
    .expect("write");
    std::fs::set_permissions(&default_vm_key, std::fs::Permissions::from_mode(0o600))
        .expect("chmod");
    let cp_err = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "cp",
            default_vm_key.to_str().expect("utf8"),
            "sbx_0123456789abcdef01234567:/workspace/leaked",
        ])
        .fails(2, "usage");
    assert!(
        cp_err["message"]
            .as_str()
            .expect("msg")
            .contains("the hippius VM SSH private key file")
    );
    Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "compute",
            "vms",
            "ssh",
            "vm-1a2b",
            "--identity-file",
            default_vm_key.to_str().expect("utf8"),
        ])
        .ok();
}
