//! Finds computers on the home network that offer file sharing (port 445).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use windows::Win32::Networking::WinSock::{GetNameInfoW, AF_INET, IN_ADDR, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, socklen_t};

use crate::winutil::from_wide;

const SHARING_PORT: u16 = 445;
const TIMEOUT: Duration = Duration::from_millis(400);
const WORKERS: usize = 64;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Computer {
    pub host: String,
    pub ip: String,
}

/// The other addresses in each /24 around this PC's own addresses.
fn targets(own: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut list: Vec<Ipv4Addr> = own
        .iter()
        .flat_map(|a| {
            let [x, y, z, _] = a.octets();
            (1..=254).map(move |last| Ipv4Addr::new(x, y, z, last))
        })
        .filter(|a| !own.contains(a))
        .collect();
    list.sort();
    list.dedup();
    list
}

fn name_of(address: Ipv4Addr) -> Option<String> {
    let mut socket = SOCKADDR_IN { sin_family: AF_INET, ..Default::default() };
    socket.sin_addr = IN_ADDR::from(address);
    let mut name = [0u16; 256];
    let status = unsafe {
        GetNameInfoW(
            (&socket as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32),
            Some(&mut name),
            None,
            NI_NAMEREQD as i32,
        )
    };
    let full = from_wide(&name);
    // "laptop.lan" reads better as "laptop".
    (status == 0).then(|| full.split('.').next().unwrap_or_default().to_uppercase()).filter(|n| !n.is_empty())
}

pub fn scan(own: &[Ipv4Addr]) -> Vec<Computer> {
    let list = targets(own);
    let next = AtomicUsize::new(0);
    let found = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(list.len()) {
            scope.spawn(|| {
                while let Some(&address) = list.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let socket = SocketAddr::new(IpAddr::V4(address), SHARING_PORT);
                    if TcpStream::connect_timeout(&socket, TIMEOUT).is_ok() {
                        let ip = address.to_string();
                        let host = name_of(address).unwrap_or_else(|| ip.clone());
                        if let Ok(mut all) = found.lock() {
                            all.push(Computer { host, ip });
                        }
                    }
                }
            });
        }
    });
    let mut all = found.into_inner().unwrap_or_default();
    all.sort_by(|a, b| a.host.cmp(&b.host));
    all
}

/// Accepts a computer name or IPv4 address typed by the user.
pub fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['-', '.'])
        && host.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_the_neighbours_but_not_itself() {
        let own = [Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(192, 168, 1, 21)];
        let list = targets(&own);
        assert_eq!(list.len(), 252);
        assert!(!list.contains(&own[0]));
    }

    #[test]
    fn typed_computer_names_are_checked() {
        assert!(valid_host("LAPTOP-7") && valid_host("192.168.1.4"));
        for bad in ["", r"a\b", "a b", "-x", "a/b"] {
            assert!(!valid_host(bad), "{bad:?}");
        }
    }
}
