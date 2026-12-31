//! MNDP (UDP port 5678) neighbor discovery decoder and background listener.
//!
//! Compatible with OpenROS-Rust (`crates/openros-daemons/src/mndp.rs`) and RouterOS.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MNDP_PORT: u16 = 5678;

const TLV_MAC: u16 = 1;
const TLV_IDENTITY: u16 = 5;
const TLV_VERSION: u16 = 7;
const TLV_PLATFORM: u16 = 8;
const TLV_UPTIME: u16 = 10;
const TLV_SOFTWARE_ID: u16 = 11;
const TLV_BOARD: u16 = 12;
const TLV_INTERFACE: u16 = 16;
const TLV_IPV4: u16 = 17;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub identity: String,
    pub mac: String,
    pub ipv4: String,
    pub interface: String,
    pub platform: String,
    pub version: String,
    pub board: String,
    pub software_id: String,
    pub uptime_secs: u32,
    pub last_seen_unix: u64,
}

impl Neighbor {
    pub fn key(&self) -> String {
        if !self.mac.is_empty() && self.mac != "00:00:00:00:00:00" {
            self.mac.clone()
        } else {
            self.ipv4.clone()
        }
    }
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn format_uptime(secs: u32) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hours = rem / 3_600;
    let mins = (rem % 3_600) / 60;
    let s = rem % 60;
    if days > 0 {
        format!("{days}d {hours:02}:{mins:02}:{s:02}")
    } else {
        format!("{hours:02}:{mins:02}:{s:02}")
    }
}

/// Decode an MNDP UDP datagram into a [`Neighbor`]. Returns `None` if malformed.
pub fn decode_packet(data: &[u8], src_addr: SocketAddr, now_unix: u64) -> Option<Neighbor> {
    if data.len() < 4 {
        return None;
    }
    let mut mac_bytes = [0u8; 6];
    let mut identity = String::new();
    let mut version = String::new();
    let mut platform = String::new();
    let mut uptime_secs = 0u32;
    let mut software_id = String::new();
    let mut board = String::new();
    let mut interface = String::new();
    let mut ipv4: Option<Ipv4Addr> = None;

    let mut pos = 4;
    while pos + 4 <= data.len() {
        let kind = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + len > data.len() {
            return None;
        }
        let val = &data[pos..pos + len];
        pos += len;

        match kind {
            TLV_MAC if val.len() == 6 => mac_bytes.copy_from_slice(val),
            TLV_IDENTITY => identity = String::from_utf8_lossy(val).into_owned(),
            TLV_VERSION => version = String::from_utf8_lossy(val).into_owned(),
            TLV_PLATFORM => platform = String::from_utf8_lossy(val).into_owned(),
            TLV_UPTIME if val.len() == 4 => {
                uptime_secs = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
            }
            TLV_SOFTWARE_ID => software_id = String::from_utf8_lossy(val).into_owned(),
            TLV_BOARD => board = String::from_utf8_lossy(val).into_owned(),
            TLV_INTERFACE => interface = String::from_utf8_lossy(val).into_owned(),
            TLV_IPV4 if val.len() == 4 => {
                ipv4 = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            _ => {}
        }
    }

    let ip_str = match ipv4 {
        Some(ip) => ip.to_string(),
        None => src_addr.ip().to_string(),
    };

    Some(Neighbor {
        identity,
        mac: format_mac(&mac_bytes),
        ipv4: ip_str,
        interface,
        platform,
        version,
        board,
        software_id,
        uptime_secs,
        last_seen_unix: now_unix,
    })
}

pub struct MndpListener {
    entries: Arc<Mutex<BTreeMap<String, Neighbor>>>,
    status: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
}

impl MndpListener {
    pub fn start() -> Self {
        let entries = Arc::new(Mutex::new(BTreeMap::new()));
        let status = Arc::new(Mutex::new(format!("Listening on UDP 0.0.0.0:{MNDP_PORT}")));
        let stop = Arc::new(AtomicBool::new(false));

        let entries_bg = Arc::clone(&entries);
        let status_bg = Arc::clone(&status);
        let stop_bg = Arc::clone(&stop);

        thread::spawn(move || {
            let sock = match UdpSocket::bind(("0.0.0.0", MNDP_PORT)) {
                Ok(s) => s,
                Err(e) => {
                    if let Ok(mut st) = status_bg.lock() {
                        *st = format!("UDP {MNDP_PORT} unavailable: {e}");
                    }
                    return;
                }
            };
            let _ = sock.set_broadcast(true);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));

            // Send an initial MNDP solicitation packet (4 zero bytes).
            let _ = sock.send_to(&[0u8; 4], ("255.255.255.255", MNDP_PORT));

            let mut buf = [0u8; 2048];
            while !stop_bg.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        if let Some(item) = decode_packet(&buf[..n], src, now)
                            && let Ok(mut map) = entries_bg.lock()
                        {
                            map.insert(item.key(), item);
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });

        Self {
            entries,
            status,
            stop,
        }
    }

    pub fn send_probe(&self) {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            let _ = sock.set_broadcast(true);
            let _ = sock.send_to(&[0u8; 4], ("255.255.255.255", MNDP_PORT));
        }
    }

    pub fn snapshot(&self) -> Vec<Neighbor> {
        self.entries
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn status(&self) -> String {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "unknown".into())
    }

    pub fn clear(&self) {
        if let Ok(mut m) = self.entries.lock() {
            m.clear();
        }
    }
}

impl Drop for MndpListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_tlv(buf: &mut Vec<u8>, kind: u16, value: &[u8]) {
        buf.extend_from_slice(&kind.to_be_bytes());
        buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
        buf.extend_from_slice(value);
    }

    #[test]
    fn decodes_openros_mndp_packet() {
        let mut pkt = vec![0x00, 0x00, 0x00, 0x05];
        push_tlv(&mut pkt, TLV_MAC, &[0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]);
        push_tlv(&mut pkt, TLV_IDENTITY, b"OpenROS-Edge");
        push_tlv(&mut pkt, TLV_VERSION, b"0.8.2");
        push_tlv(&mut pkt, TLV_PLATFORM, b"OpenROS-Rust");
        push_tlv(&mut pkt, TLV_UPTIME, &90_061u32.to_le_bytes());
        push_tlv(&mut pkt, TLV_SOFTWARE_ID, b"OROS-3ECE-A2B3");
        push_tlv(&mut pkt, TLV_BOARD, b"x86_64");
        push_tlv(&mut pkt, TLV_INTERFACE, b"ether1");
        push_tlv(&mut pkt, TLV_IPV4, &[192, 168, 200, 5]);

        let src: SocketAddr = "192.168.200.5:5678".parse().expect("addr");
        let n = decode_packet(&pkt, src, 1234).expect("decode");
        assert_eq!(n.mac, "AA:BB:CC:11:22:33");
        assert_eq!(n.identity, "OpenROS-Edge");
        assert_eq!(n.version, "0.8.2");
        assert_eq!(n.platform, "OpenROS-Rust");
        assert_eq!(n.software_id, "OROS-3ECE-A2B3");
        assert_eq!(n.ipv4, "192.168.200.5");
        assert_eq!(format_uptime(n.uptime_secs), "1d 01:01:01");
    }

    #[test]
    fn rejects_truncated_mndp_packet() {
        let src: SocketAddr = "10.0.0.1:5678".parse().expect("addr");
        assert!(decode_packet(&[0, 0], src, 0).is_none());
        assert!(decode_packet(&[0, 0, 0, 1, 0x00, 0x05, 0x00, 0x10, b'a'], src, 0).is_none());
    }
}
