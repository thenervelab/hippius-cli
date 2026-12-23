//! A loopback origin on which every connection is refused, for a test that must reach no
//! server: never a fixed port such as 9, where something may listen. Shared by the e2e and
//! the scripts tests, which each include this file.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::OnceLock;

/// `http://127.0.0.1:<port>`, the same for the whole test process.
pub(crate) fn no_server() -> &'static str {
    static ORIGIN: OnceLock<String> = OnceLock::new();
    ORIGIN.get_or_init(|| format!("http://{}", closed_port()))
}

/// Linux refuses a connection to a TCP socket that is bound and not listening, so the port is
/// held that way for the life of the process: no other socket can take it. The socket is
/// close-on-exec, so no process a test starts keeps it, and it is never closed.
#[cfg(target_os = "linux")]
static HELD: OnceLock<std::os::fd::OwnedFd> = OnceLock::new();

#[cfg(target_os = "linux")]
fn closed_port() -> SocketAddrV4 {
    use rustix::net::{AddressFamily, SocketType};
    let socket = rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None)
        .expect("open a TCP socket");
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)
        .expect("mark the socket close-on-exec");
    rustix::net::bind(&socket, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind a loopback port");
    let bound = SocketAddrV4::try_from(rustix::net::getsockname(&socket).expect("the port"))
        .expect("an IPv4 address");
    assert!(HELD.set(socket).is_ok(), "the port is held once");
    bound
}

/// macOS drops a connection to a socket that is bound and not listening, so a client waits
/// for its timeout, and a port that is bound, released and reused can be handed to the next
/// socket bound to port 0, a test server whose test then answers another test's request.
/// So the port is one below the range the kernel picks a port 0 from
/// (`net.inet.ip.portrange.first`, 49152 by default): no socket this process binds to port
/// 0 can get it. Where nothing listens there, a connection is refused at once; the first such
/// port counting down from the range is used, and it is checked to refuse. The port is not
/// held: another process that binds that exact port after the check could still take it.
#[cfg(not(target_os = "linux"))]
fn closed_port() -> SocketAddrV4 {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    let first = ephemeral_first();
    (first.saturating_sub(1_000)..first)
        .rev()
        .map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        .find(|candidate| {
            TcpStream::connect_timeout(&SocketAddr::V4(*candidate), Duration::from_secs(2))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused)
        })
        .unwrap_or_else(|| panic!("no port in the 1000 below {first} refuses a connection"))
}

/// The lowest port the kernel picks for a socket bound to port 0.
#[cfg(not(target_os = "linux"))]
fn ephemeral_first() -> u16 {
    let output = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "net.inet.ip.portrange.first"])
        .output()
        .expect("run sysctl");
    assert!(output.status.success(), "sysctl: {output:?}");
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("net.inet.ip.portrange.first is a port")
}

/// No socket this process binds to port 0 can take the closed port, and a connection to it is
/// refused at once (on macOS the port used to be released and could be reused).
#[test]
fn no_socket_bound_to_port_0_can_take_the_closed_port() {
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;
    let origin = no_server();
    let port: u16 = origin
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .expect("the origin ends in a port");
    #[cfg(target_os = "linux")]
    assert_eq!(
        TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .expect_err("the port is held")
            .kind(),
        std::io::ErrorKind::AddrInUse
    );
    #[cfg(not(target_os = "linux"))]
    assert!(port < ephemeral_first(), "{port}");
    // A hundred servers started meanwhile never get it.
    let servers: Vec<TcpListener> = (0..100)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a loopback port"))
        .collect();
    for server in &servers {
        assert_ne!(server.local_addr().expect("the port").port(), port);
    }
    let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let refused = TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .expect_err("nothing listens on the closed port");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
}
