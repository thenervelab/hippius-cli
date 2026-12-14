//! End-to-end tests for zero-install `hipc compute vms ssh` and `hipc compute vms ssh-proxy`.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;

use hippius::routes::compute;
use hippius::sandbox::compute_ws_accept;
use serde_json::json;

use crate::common::{Hipc, Home, Reply, Server, TOKEN, route_each_of, route_of};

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
fn ssh_proxy_dry_runs_pumps_bidirectional_bytes_and_validates_tickets() {
    let home = Home::new();
    let empty_srv = Server::start(vec![]);

    let dry = Hipc::against(&home, &empty_srv)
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

    // Live bidirectional byte streaming over `ssh-proxy`.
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
    let proxy_run = Hipc::against(&home, &srv)
        .stdin(b"SSH-2.0-client\r\n")
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"]);
    assert_eq!(proxy_run.code(), Some(0), "{}", proxy_run.stderr());
    assert_eq!(proxy_run.stdout(), "SSH-2.0-OpenSSH_9.6\r\nPONG-PAYLOAD");
    ws_thread.join().expect("join ws thread");

    // Malformed ticket body and vm_id mismatch fail closed.
    let srv_bad = Server::start(vec![route_each_of(
        &compute::VM_SSH_TICKET,
        [&"vm-1a2b"],
        vec![
            Reply::json(200, "{}"),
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
        ],
    )]);
    Hipc::against(&home, &srv_bad)
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"])
        .fails(1, "internal");
    Hipc::against(&home, &srv_bad)
        .run(&["compute", "vms", "ssh-proxy", "vm-1a2b"])
        .fails(1, "validation");
}

#[test]
fn vms_ssh_spawns_openssh_with_proxy_command_pins_host_keys_and_withholds_tokens_from_argv() {
    let home = Home::new();
    let id_file = home.file("custom_id", b"-----BEGIN OPENSSH PRIVATE KEY-----\nx\n");
    let argv_out = home.path().join("ssh_argv.txt");
    let mock_ssh = home.file(
        "mock_ssh.sh",
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit \"${{MOCK_SSH_EXIT:-0}}\"\n",
            argv_out.display()
        )
        .as_bytes(),
    );
    std::fs::set_permissions(&mock_ssh, std::fs::Permissions::from_mode(0o700))
        .expect("chmod mock ssh");

    let empty_srv = Server::start(vec![]);
    let dry = Hipc::against(&home, &empty_srv)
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
    assert_eq!(dry["requests"].as_array().expect("reqs").len(), 1);

    let srv = Server::start(vec![route_each_of(
        &compute::VM_SSH_TICKET,
        [&"vm-1a2b"],
        vec![
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_ssh_cmd_1",
                    "ws_url": "ws://127.0.0.1:19999/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "default_user": "ubuntu",
                    "host_key_fingerprint": "ssh-ed25519 YWJj server",
                    "expires_in": 60,
                })
                .to_string(),
            ),
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_ssh_cmd_2",
                    "ws_url": "ws://127.0.0.1:19999/ws/compute/vms/vm-1a2b/terminal/",
                    "vm_id": "vm-1a2b",
                    "default_user": "ubuntu",
                    "host_key_fingerprint": "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0",
                    "expires_in": 60,
                })
                .to_string(),
            ),
        ],
    )]);

    let run_ok = Hipc::against(&home, &srv)
        .env("HIPPIUS_SSH_BIN", mock_ssh.to_str().expect("utf8"))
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
    let recorded_argv = std::fs::read_to_string(&argv_out).expect("read ssh argv");
    assert!(!recorded_argv.contains(TOKEN), "{recorded_argv}");
    assert!(!recorded_argv.contains("tkt_ssh_cmd_1"), "{recorded_argv}");
    assert!(
        recorded_argv.contains("ProxyCommand=") && recorded_argv.contains("'ssh-proxy' 'vm-1a2b'"),
        "{recorded_argv}"
    );
    assert!(
        recorded_argv.contains("StrictHostKeyChecking=yes"),
        "{recorded_argv}"
    );
    assert!(recorded_argv.contains("-l\nadmin\n-i\n"), "{recorded_argv}");
    assert!(
        recorded_argv.contains("-L\n8080:127.0.0.1:8000\n--\nvm-1a2b\nuname\n-a"),
        "{recorded_argv}"
    );

    // Non-zero ssh exit maps to exit 1 unavailable.
    Hipc::against(&home, &srv)
        .env("HIPPIUS_SSH_BIN", mock_ssh.to_str().expect("utf8"))
        .env("MOCK_SSH_EXIT", "255")
        .run(&["compute", "vms", "ssh", "vm-1a2b"])
        .fails(1, "unavailable");
}
