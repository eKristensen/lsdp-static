// SPDX-License-Identifier: MIT OR Apache-2.0
// lsdp-static: a static LSDP responder (README.md). Written by an AI (Claude); provided as is, use at your own risk.
//
// LSDP (Lenbrook Service Discovery Protocol, UDP broadcast on port 11430) is how the BluOS apps find Bluesound
// players. A player answers a query on its own network only, as broadcast doesn't cross networks. This program answers
// for the players listed in its config file, on a router's other networks: the equivalent of static records for mDNS.
// It answers at once, repeats each answer three times against packet loss, and announces the players unasked every
// 57 s, as a player does. The tests below check the encoder against a captured Bluesound Node N130 announce, byte for
// byte apart from its node id.
//
// Usage: lsdp-static CONFIG. Linux only (SO_REUSEPORT, IP_PKTINFO and getifaddrs(3) directly); no dependencies.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(not(target_os = "linux"))]
compile_error!("lsdp-static targets Linux (SO_REUSEPORT, IP_PKTINFO and getifaddrs are used directly)");

const LSDP_PORT: u16 = 11430;
const LSDP_HEADER: [u8; 6] = [0x06, b'L', b'S', b'D', b'P', 0x01];
const MSG_QUERY_BROADCAST: u8 = 0x51; // 'Q': responders answer by broadcast
const MSG_ANNOUNCE: u8 = 0x41; // 'A'
const CLASS_ALL: u16 = 0xFFFF;
// The classes the apps list as players.
const PLAYER_CLASSES: [u16; 4] = [0x0001, 0x0003, 0x0006, 0x0008];

// Each answer goes out this many times, this far apart: UDP is lossy.
const REPEAT: u32 = 3;
const SPACING: Duration = Duration::from_millis(40);
// Unasked announces every 57 s, give or take 6, a player's own rate.
const INTERVAL_S: u64 = 57;
const JITTER_S: u64 = 6;
// The same answer to the same network is sent at most once in this time: a client's queries come in bursts.
const MIN_GAP: Duration = Duration::from_millis(250);

/// A line to stdout or stderr. A write that fails (the log reader gone, a full disk) is dropped: println! would panic
/// on it, and with panic = "abort" a lost log would stop the responder.
macro_rules! log {
    ($stream:ident, $($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::$stream().lock(), $($arg)*);
    }};
}

// ---------------------------------------------------------------------------
// wire format
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct Record {
    class: u16,
    txt: Vec<(String, String)>, // ordered: the wire has no notion of a map
}

#[derive(Clone, Debug, PartialEq)]
struct Node {
    id: Vec<u8>,
    addr: Ipv4Addr,
    records: Vec<Record>,
}

impl Record {
    fn encoded_len(&self) -> usize {
        let mut n = 3; // class (2) + txt count (1)
        for (k, v) in &self.txt {
            n += 1 + k.len() + 1 + v.len();
        }
        n
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.txt.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

fn encode_record(out: &mut Vec<u8>, r: &Record) {
    out.extend_from_slice(&r.class.to_be_bytes());
    out.push(r.txt.len() as u8);
    for (k, v) in &r.txt {
        out.push(k.len() as u8);
        out.extend_from_slice(k.as_bytes());
        out.push(v.len() as u8);
        out.extend_from_slice(v.as_bytes());
    }
}

/// Encode one Announce message (no datagram header). The caller guarantees the records fit: every message is
/// length-prefixed with a single byte, so a message body cannot exceed 255 bytes including that byte.
fn encode_announce_msg(node: &Node, records: &[Record]) -> Vec<u8> {
    let mut body = vec![MSG_ANNOUNCE];
    body.push(node.id.len() as u8);
    body.extend_from_slice(&node.id);
    body.push(4);
    body.extend_from_slice(&node.addr.octets());
    body.push(records.len() as u8);
    for r in records {
        encode_record(&mut body, r);
    }
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push((body.len() + 1) as u8); // length byte counts itself
    out.extend_from_slice(&body);
    out
}

/// Fixed cost of an Announce message before any records: length, type, node id, address and record count.
fn announce_overhead(node: &Node) -> usize {
    1 + 1 + 1 + node.id.len() + 1 + 4 + 1
}

/// Build the datagram announcing `node`. Records are packed greedily into as many Announce messages as it takes: the
/// protocol allows an announcement to be split across several messages when one node's info does not fit, and a
/// single length byte caps a message at 255 bytes.
fn encode_announce(node: &Node) -> Result<Vec<u8>, String> {
    let mut out = LSDP_HEADER.to_vec();
    let overhead = announce_overhead(node);
    let mut batch: Vec<Record> = Vec::new();
    let mut used = overhead;
    for r in &node.records {
        let rlen = r.encoded_len();
        if overhead + rlen > 255 {
            return Err(format!(
                "node {}: the record for class 0x{:04X} is {} bytes and cannot fit in one LSDP message (255 byte \
                 limit): shorten its TXT values",
                hex(&node.id),
                r.class,
                rlen
            ));
        }
        if used + rlen > 255 || batch.len() == 255 {
            out.extend_from_slice(&encode_announce_msg(node, &batch));
            batch.clear();
            used = overhead;
        }
        used += rlen;
        batch.push(r.clone());
    }
    if !batch.is_empty() || node.records.is_empty() {
        out.extend_from_slice(&encode_announce_msg(node, &batch));
    }
    Ok(out)
}

struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        let v = *self.b.get(self.i).ok_or("truncated")?;
        self.i += 1;
        Ok(v)
    }
    fn u16(&mut self) -> Result<u16, String> {
        let hi = self.u8()? as u16;
        let lo = self.u8()? as u16;
        Ok((hi << 8) | lo)
    }
}

/// The classes asked for by each broadcast query ('Q') in a datagram. Every message is length-prefixed, so any other
/// type (announces, deletes, unicast queries) is skipped rather than aborting the parse: the version byte is only
/// raised for incompatible changes, so a parser must tolerate new types.
fn parse_queries(data: &[u8]) -> Result<Vec<Vec<u16>>, String> {
    if data.len() < 6 || &data[1..5] != b"LSDP" {
        return Err("not an LSDP datagram".into());
    }
    let hlen = data[0] as usize;
    if hlen < 6 || hlen > data.len() {
        return Err("bad header length".into());
    }
    let mut queries = Vec::new();
    let mut i = hlen;
    while i < data.len() {
        let mlen = data[i] as usize;
        if mlen == 0 || i + mlen > data.len() {
            return Err(format!("truncated message at offset {i}"));
        }
        let body = &data[i + 1..i + mlen];
        i += mlen;
        if body.first() != Some(&MSG_QUERY_BROADCAST) {
            continue;
        }
        let mut c = Cursor { b: body, i: 1 };
        let n = c.u8()? as usize;
        let mut classes = Vec::with_capacity(n);
        for _ in 0..n {
            classes.push(c.u16()?);
        }
        queries.push(classes);
    }
    Ok(queries)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// config file
// ---------------------------------------------------------------------------
//
//   # a comment
//   interface lan
//   node 00:00:5e:00:53:03 192.168.10.10
//     service 0x0001 name="Bluesound Node" port=11000 model=N130 version=3.20.52 zs=0
//
// `interface` names a network to answer on: repeatable, at least one. `service` lines attach to the node above them.
// Values may be quoted; TXT keys keep the order they are written in. The node id is the player's MAC as the player
// itself announces it (00:00:5e:00:53:03, 00-00-5e-00-53-03 or 00005e005303): it is the key a controller recognises
// a player by, so any other id shows the player twice.

struct Config {
    interfaces: Vec<String>,
    nodes: Vec<Node>,
}

fn parse_class(s: &str) -> Result<u16, String> {
    let t = s.trim();
    let named = match t.to_ascii_lowercase().as_str() {
        "player" => Some(0x0001),
        "server" => Some(0x0002),
        "secondary" => Some(0x0003),
        "sovi-mfg" => Some(0x0004),
        "sovi-keypad" => Some(0x0005),
        "pair-slave" => Some(0x0006),
        "remote-web-ui" => Some(0x0007),
        "hub" => Some(0x0008),
        _ => None,
    };
    if let Some(c) = named {
        return Ok(c);
    }
    let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(h, 16)
    } else {
        t.parse::<u16>()
    };
    v.map_err(|_| format!("bad class {t:?} (use 0x0001, 1, or a name like `player`)"))
}

fn parse_node_id(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| *c != ':' && *c != '-' && *c != '.').collect();
    if !clean.len().is_multiple_of(2) || clean.is_empty() || clean.len() > 510 || !clean.is_ascii() {
        return Err(format!("bad node id {s:?}"));
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| format!("bad node id {s:?}")))
        .collect()
}

/// Split a line into whitespace-separated tokens, honouring "double quotes".
fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if in_quotes {
        return Err("unterminated quote".into());
    }
    if has {
        out.push(cur);
    }
    Ok(out)
}

fn parse_config(text: &str) -> Result<Config, String> {
    let mut interfaces: Vec<String> = Vec::new();
    let mut nodes: Vec<Node> = Vec::new();
    for (lineno, raw) in text.lines().enumerate() {
        // '#' starts a comment outside quotes only.
        let line = match raw.find('#') {
            Some(at) if raw[..at].matches('"').count() % 2 == 0 => &raw[..at],
            _ => raw,
        };
        let err = |e: String| format!("line {}: {e}", lineno + 1);
        let toks = tokenize(line).map_err(err)?;
        if toks.is_empty() {
            continue;
        }
        match toks[0].as_str() {
            "interface" => {
                if toks.len() != 2 {
                    return Err(err("expected: interface <name>".into()));
                }
                if interfaces.contains(&toks[1]) {
                    return Err(err(format!("interface {:?} twice", toks[1])));
                }
                interfaces.push(toks[1].clone());
            }
            "node" => {
                if toks.len() != 3 {
                    return Err(err("expected: node <id> <ipv4>".into()));
                }
                let addr: Ipv4Addr = toks[2]
                    .parse()
                    .map_err(|_| err(format!("bad IPv4 address {:?}", toks[2])))?;
                let id = parse_node_id(&toks[1]).map_err(err)?;
                if nodes.iter().any(|n| n.id == id) {
                    return Err(err(format!(
                        "node id {} twice: ids are the key a controller goes by",
                        hex(&id)
                    )));
                }
                nodes.push(Node {
                    id,
                    addr,
                    records: Vec::new(),
                });
            }
            "service" => {
                let node = nodes
                    .last_mut()
                    .ok_or_else(|| err("`service` before any `node` line".into()))?;
                if toks.len() < 2 {
                    return Err(err("expected: service <class> [key=value ...]".into()));
                }
                let class = parse_class(&toks[1]).map_err(err)?;
                let mut txt: Vec<(String, String)> = Vec::new();
                for t in &toks[2..] {
                    let (k, v) = t
                        .split_once('=')
                        .ok_or_else(|| err(format!("expected key=value, got {t:?}")))?;
                    if k.is_empty() || k.len() > 255 || v.len() > 255 {
                        return Err(err(format!("TXT key/value out of range in {t:?}")));
                    }
                    if txt.iter().any(|(ek, _)| ek == k) {
                        return Err(err(format!("duplicate TXT key {k:?}")));
                    }
                    txt.push((k.to_string(), v.to_string()));
                }
                // A player class with no port: the protocol's default, 11000, said out loud.
                if PLAYER_CLASSES.contains(&class) && !txt.iter().any(|(k, _)| k == "port") {
                    txt.push(("port".into(), "11000".into()));
                }
                node.records.push(Record { class, txt });
            }
            other => return Err(err(format!("unknown directive {other:?}"))),
        }
    }
    if interfaces.is_empty() {
        return Err("no `interface` line: no network to answer on".into());
    }
    if nodes.is_empty() {
        return Err("no `node` line: nothing to announce".into());
    }
    for n in &nodes {
        if n.records.is_empty() {
            return Err(format!("node {} has no `service` lines", hex(&n.id)));
        }
        encode_announce(n)?; // an oversize record shows now, not at the first query
    }
    Ok(Config { interfaces, nodes })
}

// ---------------------------------------------------------------------------
// sockets and interfaces (Linux)
// ---------------------------------------------------------------------------

#[allow(non_camel_case_types)]
type c_void = std::ffi::c_void;

const AF_INET: u16 = 2;
const SOCK_DGRAM: i32 = 2;
const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_BROADCAST: i32 = 6;
const SO_REUSEPORT: i32 = 15;
const IPPROTO_IP: i32 = 0;
const IP_PKTINFO: i32 = 8;
const ENODEV: i32 = 19;
const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;

#[repr(C)]
struct SockaddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
struct IfAddrs {
    ifa_next: *mut IfAddrs,
    ifa_name: *const std::ffi::c_char,
    ifa_flags: u32,
    ifa_addr: *const SockaddrIn,
    ifa_netmask: *const SockaddrIn,
    ifa_ifu: *const SockaddrIn, // broadaddr for a broadcast interface
    ifa_data: *mut c_void,
}

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const c_void, len: u32) -> i32;
    fn bind(fd: i32, addr: *const SockaddrIn, len: u32) -> i32;
    fn close(fd: i32) -> i32;
    fn getifaddrs(list: *mut *mut IfAddrs) -> i32;
    fn freeifaddrs(list: *mut IfAddrs);
    fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
    fn sendmsg(fd: i32, msg: *const MsgHdr, flags: i32) -> isize;
}

#[repr(C)]
struct IoVec {
    base: *const c_void,
    len: usize,
}

#[cfg(all(target_env = "musl", target_pointer_width = "64", target_endian = "big"))]
compile_error!("MsgHdr assumes musl's padding follows msg_iovlen and msg_controllen, as on little-endian targets");

/// struct msghdr. musl declares msg_iovlen and msg_controllen as int and socklen_t with padding after them, glibc as
/// size_t: on a 64-bit little-endian target (aarch64, x86_64) a usize holding a small value is the same bytes in both.
#[repr(C)]
struct MsgHdr {
    name: *const SockaddrIn,
    namelen: u32,
    iov: *const IoVec,
    iovlen: usize,
    control: *const c_void,
    controllen: usize,
    flags: i32,
}

/// struct cmsghdr followed by struct in_pktinfo: the interface a datagram leaves by.
#[repr(C)]
struct PktInfoCmsg {
    len: usize,
    level: i32,
    ty: i32,
    ifindex: i32,
    spec_dst: [u8; 4],
    addr: [u8; 4],
}

/// Send `data` to `to`:LSDP_PORT out of the interface `ifindex` only (IP_PKTINFO): the kernel puts it on that
/// interface or fails the send, and never routes it out of another (the default route, say) whatever the routing
/// table says about `to`. No capability needed, unlike SO_BINDTODEVICE.
fn send_on(sock: &UdpSocket, ifindex: u32, to: Ipv4Addr, data: &[u8]) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let sa = SockaddrIn {
        sin_family: AF_INET,
        sin_port: LSDP_PORT.to_be(),
        sin_addr: to.octets(),
        sin_zero: [0; 8],
    };
    let iov = IoVec {
        base: data.as_ptr() as *const c_void,
        len: data.len(),
    };
    // CMSG_LEN(sizeof(struct in_pktinfo)): the header, aligned to size_t, and the 12-byte in_pktinfo.
    let hdr = (std::mem::size_of::<usize>() + 8).next_multiple_of(std::mem::size_of::<usize>());
    let cmsg = PktInfoCmsg {
        len: hdr + 12,
        level: IPPROTO_IP,
        ty: IP_PKTINFO,
        ifindex: ifindex as i32,
        spec_dst: [0; 4],
        addr: [0; 4],
    };
    let msg = MsgHdr {
        name: &sa,
        namelen: std::mem::size_of::<SockaddrIn>() as u32,
        iov: &iov,
        iovlen: 1,
        control: &cmsg as *const PktInfoCmsg as *const c_void,
        controllen: std::mem::size_of::<PktInfoCmsg>(), // CMSG_SPACE(12)
        flags: 0,
    };
    if unsafe { sendmsg(sock.as_raw_fd(), &msg, 0) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct Iface {
    name: String,
    index: u32,
    addr: Ipv4Addr,
    netmask: Ipv4Addr,
    broadcast: Ipv4Addr,
}

impl Iface {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        let (a, m, b) = (u32::from(self.addr), u32::from(self.netmask), u32::from(ip));
        a & m == b & m
    }
}

/// The interfaces that are up, not loopback, and have an IPv4 address with a broadcast address.
fn interfaces() -> Result<Vec<Iface>, String> {
    let mut list: *mut IfAddrs = std::ptr::null_mut();
    let mut out = Vec::new();
    unsafe {
        if getifaddrs(&mut list) != 0 {
            return Err(format!("getifaddrs: {}", std::io::Error::last_os_error()));
        }
        let mut p = list;
        while !p.is_null() {
            let e = &*p;
            p = e.ifa_next;
            if e.ifa_addr.is_null() || (*e.ifa_addr).sin_family != AF_INET {
                continue;
            }
            if e.ifa_flags & IFF_UP == 0 || e.ifa_flags & IFF_LOOPBACK != 0 {
                continue;
            }
            if e.ifa_flags & IFF_BROADCAST == 0 || e.ifa_ifu.is_null() || e.ifa_netmask.is_null() {
                continue;
            }
            let index = if_nametoindex(e.ifa_name);
            if index == 0 {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(e.ifa_name).to_string_lossy().into_owned();
            let addr = Ipv4Addr::from((*e.ifa_addr).sin_addr);
            let netmask = Ipv4Addr::from((*e.ifa_netmask).sin_addr);
            let broadcast = Ipv4Addr::from((*e.ifa_ifu).sin_addr);
            if broadcast.is_unspecified() {
                continue;
            }
            out.push(Iface {
                name,
                index,
                addr,
                netmask,
                broadcast,
            });
        }
        freeifaddrs(list);
    }
    Ok(out)
}

/// Each named interface, or an error naming the first that isn't up with an IPv4 address. An interface with several
/// addresses counts with its first.
fn select_ifaces(names: &[String]) -> Result<Vec<Iface>, String> {
    let all = interfaces()?;
    names
        .iter()
        .map(|w| {
            all.iter().find(|i| &i.name == w).cloned().ok_or_else(|| {
                let have: Vec<&str> = all.iter().map(|i| i.name.as_str()).collect();
                format!(
                    "no up, broadcast-capable IPv4 interface called {w:?} (have: {})",
                    have.join(", ")
                )
            })
        })
        .collect()
}

/// Bind 0.0.0.0:11430 with the options LSDP needs; std cannot set socket options before bind(). SO_REUSEADDR lets
/// another program share the port (another user's lsdp-static, a capture): a broadcast reaches every such socket.
/// SO_REUSEPORT too, as the controllers set it.
fn bind_socket(port: u16) -> Result<UdpSocket, String> {
    use std::os::fd::FromRawFd;
    unsafe {
        let fd = socket(AF_INET as i32, SOCK_DGRAM, 0);
        if fd < 0 {
            return Err(format!("socket: {}", std::io::Error::last_os_error()));
        }
        let on: i32 = 1;
        let p = &on as *const i32 as *const c_void;
        let len = std::mem::size_of::<i32>() as u32;
        for (name, what) in [
            (SO_REUSEADDR, "SO_REUSEADDR"),
            (SO_REUSEPORT, "SO_REUSEPORT"),
            (SO_BROADCAST, "SO_BROADCAST"),
        ] {
            if setsockopt(fd, SOL_SOCKET, name, p, len) != 0 {
                let e = std::io::Error::last_os_error();
                close(fd);
                return Err(format!("setsockopt {what}: {e}"));
            }
        }
        let sa = SockaddrIn {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: [0, 0, 0, 0],
            sin_zero: [0; 8],
        };
        if bind(fd, &sa, std::mem::size_of::<SockaddrIn>() as u32) != 0 {
            let e = std::io::Error::last_os_error();
            close(fd);
            return Err(format!("bind 0.0.0.0:{port}: {e}"));
        }
        Ok(UdpSocket::from_raw_fd(fd))
    }
}

// ---------------------------------------------------------------------------
// the responder
// ---------------------------------------------------------------------------

/// xorshift64*: plenty for announce jitter.
struct Rng(u64);

impl Rng {
    fn new() -> Self {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos();
        Rng(n as u64 ^ (std::process::id() as u64) << 21 ^ 0x9E3779B97F4A7C15)
    }
    fn below(&mut self, n: u64) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        if n == 0 {
            0
        } else {
            x.wrapping_mul(0x2545F4914F6CDD1D) % n
        }
    }
}

fn describe(node: &Node) -> String {
    let name = node.records.iter().find_map(|r| r.get("name")).unwrap_or("(unnamed)");
    let classes: Vec<String> = node.records.iter().map(|r| format!("0x{:04X}", r.class)).collect();
    format!("{} [{}] {} {}", node.addr, hex(&node.id), name, classes.join("+"))
}

/// One announce of one node, to one network (an index into Serve::ifaces), at a time.
struct Job {
    at: Instant,
    node: usize,
    iface: usize,
}

struct Serve {
    nodes: Vec<Node>,
    packets: Vec<Vec<u8>>, // the encoded announce per node
    ifaces: Vec<Iface>,
}

impl Serve {
    /// To the network's broadcast address, out of that network's interface only. A failed send is logged, except
    /// one to an interface that is gone (ENODEV: deleted, perhaps re-created with another index), which ends the
    /// program: its index was read at start, so only a restart (systemd's) finds the interface again.
    fn send(&self, sock: &UdpSocket, job: &Job) -> Result<(), String> {
        let i = &self.ifaces[job.iface];
        match send_on(sock, i.index, i.broadcast, &self.packets[job.node]) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ENODEV) => Err(format!(
                "interface {} (index {}) is gone: {e}; exiting, a restart finds it again",
                i.name, i.index
            )),
            Err(e) => {
                log!(stderr, "send to {}:{LSDP_PORT} on {} failed: {e}", i.broadcast, i.name);
                Ok(())
            }
        }
    }

    /// Every node to every network, now: a burst at the start, and the periodic announce.
    fn announce_all(&self, jobs: &mut Vec<Job>, at: Instant) {
        for node in 0..self.nodes.len() {
            for iface in 0..self.ifaces.len() {
                jobs.push(Job { at, node, iface });
            }
        }
    }

    fn run(&self, sock: &UdpSocket) -> Result<(), String> {
        let mut rng = Rng::new();
        let mut jobs: Vec<Job> = Vec::new();
        // The last answer per node and network, to send each at most once per MIN_GAP. Bounded: nodes x networks.
        let mut last_answer: HashMap<(usize, usize), Instant> = HashMap::new();
        let start = Instant::now();

        // A node that starts advertising sends seven announces, at t = 0, 1, 2, 3, 5, 7, 10 s, each with up to 250 ms
        // of jitter: the schedule a client uses for its queries.
        for t in [0u64, 1, 2, 3, 5, 7, 10] {
            self.announce_all(&mut jobs, start + Duration::from_millis(t * 1000 + rng.below(250)));
        }
        let mut next_periodic = start + Duration::from_secs(INTERVAL_S);

        let mut buf = [0u8; 2048];
        loop {
            // Send everything that has come due, then wait for a query until the next thing is due.
            let now = Instant::now();
            if next_periodic <= now {
                self.announce_all(&mut jobs, now);
                next_periodic = now + Duration::from_secs(INTERVAL_S - JITTER_S + rng.below(2 * JITTER_S + 1));
            }
            jobs.sort_by_key(|j| j.at);
            let due = jobs.iter().take_while(|j| j.at <= now).count();
            for j in jobs.drain(..due) {
                self.send(sock, &j)?;
            }

            let wake = jobs.first().map_or(next_periodic, |j| j.at.min(next_periodic));
            let timeout = wake
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(format!("recv: {e}")),
            };
            let src = match from {
                SocketAddr::V4(a) => *a.ip(),
                _ => continue,
            };
            // Only a query from one of this responder's own networks, answered on that network alone. Others reach
            // the socket too (it's bound to every address, and the firewall decides which networks reach it), and so
            // do this responder's own broadcasts, which loop back: they're announces, not queries.
            let Some(iface) = self.ifaces.iter().position(|i| i.contains(src)) else {
                continue;
            };
            let queries = match parse_queries(&buf[..n]) {
                Ok(q) => q,
                Err(_) => continue,
            };
            for classes in queries {
                let wanted = |c: u16| classes.contains(&CLASS_ALL) || classes.contains(&c);
                let matched: Vec<usize> = (0..self.nodes.len())
                    .filter(|i| self.nodes[*i].records.iter().any(|r| wanted(r.class)))
                    .collect();
                let now = Instant::now();
                let mut answered = 0;
                for node in matched {
                    let key = (node, iface);
                    if last_answer.get(&key).is_some_and(|t| now.duration_since(*t) < MIN_GAP) {
                        continue;
                    }
                    last_answer.insert(key, now);
                    answered += 1;
                    for k in 0..REPEAT {
                        jobs.push(Job {
                            at: now + SPACING * k,
                            node,
                            iface,
                        });
                    }
                }
                // Only a query that gets an answer is logged, so the log is limited as the answers are: one datagram
                // can hold hundreds of queries.
                if answered > 0 {
                    log!(
                        stdout,
                        "query from {from} on {}, {answered} node(s) answered",
                        self.ifaces[iface].name
                    );
                }
            }
        }
    }
}

/// Tell systemd (or Podman, for a container's unit) that the program is ready, sd_notify(3)'s READY=1: the config is
/// read, the interfaces found and the port bound, everything that can stop a start. `to` is NOTIFY_SOCKET: a path, or an
/// abstract name written with a leading '@'.
fn notify_ready(to: &std::ffi::OsStr) -> std::io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let addr = match to.as_bytes() {
        [b'@', name @ ..] => SocketAddr::from_abstract_name(name)?,
        _ => SocketAddr::from_pathname(to)?,
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &addr).map(|_| ())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = match args.as_slice() {
        [p] if !p.starts_with('-') => p,
        _ => return Err("usage: lsdp-static CONFIG".into()),
    };
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let config = parse_config(&text).map_err(|e| format!("{path}: {e}"))?;
    let packets: Vec<Vec<u8>> = config.nodes.iter().map(encode_announce).collect::<Result<_, _>>()?;
    let ifaces = select_ifaces(&config.interfaces)?;
    let sock = bind_socket(LSDP_PORT)?;
    let nets: Vec<String> = ifaces.iter().map(|i| format!("{} ({})", i.name, i.broadcast)).collect();
    log!(
        stdout,
        "lsdp-static {}: serving {} node(s) on UDP {LSDP_PORT}, on {}",
        env!("CARGO_PKG_VERSION"),
        config.nodes.len(),
        nets.join(", ")
    );
    for n in &config.nodes {
        log!(stdout, "  announcing {}", describe(n));
    }
    // Not being able to tell is no reason to stop answering; a unit that waits for it says so itself (a start timeout).
    if let Some(to) = std::env::var_os("NOTIFY_SOCKET") {
        if let Err(e) = notify_ready(&to) {
            log!(
                stderr,
                "lsdp-static: could not tell systemd that lsdp-static is ready: {e}"
            );
        }
    }
    Serve {
        nodes: config.nodes,
        packets,
        ifaces,
    }
    .run(&sock)
}

fn main() {
    if let Err(e) = run() {
        log!(stderr, "lsdp-static: {e}");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// tests: rustc --test, run by the image build
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A captured Bluesound Node N130 announce, with its node id replaced by an RFC 7042 documentation MAC. Every
    /// length is unchanged, so reproducing this exactly
    /// means the wire structure is what a real player puts there.
    fn fixture_announce() -> Vec<u8> {
        let mut e: Vec<u8> = Vec::new();
        e.extend_from_slice(&[0x06, 0x4C, 0x53, 0x44, 0x50, 0x01]); // header
        e.push(0x73); // message length 115
        e.push(0x41); // 'A'
        e.extend_from_slice(&[0x06, 0x00, 0x00, 0x5E, 0x00, 0x53, 0x03]); // node id
        e.extend_from_slice(&[0x04, 0xC0, 0xA8, 0x0A, 0x0A]); // 192.168.10.10
        e.push(0x02); // 2 records
        e.extend_from_slice(&[0x00, 0x01]); // class 0x0001
        e.push(0x05); // 5 TXT
        for (k, v) in [
            ("name", "Bluesound Node"),
            ("port", "11000"),
            ("model", "N130"),
            ("version", "3.20.52"),
            ("zs", "0"),
        ] {
            e.push(k.len() as u8);
            e.extend_from_slice(k.as_bytes());
            e.push(v.len() as u8);
            e.extend_from_slice(v.as_bytes());
        }
        e.extend_from_slice(&[0x00, 0x04]); // class 0x0004
        e.push(0x02); // 2 TXT
        for (k, v) in [("name", "Bluesound Node"), ("port", "11431")] {
            e.push(k.len() as u8);
            e.extend_from_slice(k.as_bytes());
            e.push(v.len() as u8);
            e.extend_from_slice(v.as_bytes());
        }
        e
    }

    const FIXTURE_CONFIG: &str = concat!(
        "interface lan\n",
        "node 00:00:5e:00:53:03 192.168.10.10\n",
        "  service 0x0001 name=\"Bluesound Node\" port=11000 model=N130 version=3.20.52 zs=0\n",
        "  service 0x0004 name=\"Bluesound Node\" port=11431\n",
    );

    fn config(nodes: &str) -> Result<Config, String> {
        parse_config(&format!("interface lan\n{nodes}"))
    }

    #[test]
    fn announce_is_byte_identical_to_the_captured_n130_packet() {
        let want = fixture_announce();
        assert_eq!(want.len(), 121);
        assert_eq!(want[6], 0x73);
        let c = parse_config(FIXTURE_CONFIG).unwrap();
        assert_eq!(c.interfaces, ["lan"]);
        assert_eq!(encode_announce(&c.nodes[0]).unwrap(), want);
    }

    #[test]
    fn reads_the_query_all_three_controllers_send() {
        let q = [0x06, 0x4C, 0x53, 0x44, 0x50, 0x01, 0x05, 0x51, 0x01, 0xFF, 0xFF];
        assert_eq!(parse_queries(&q).unwrap(), vec![vec![CLASS_ALL]]);
        let q2 = [
            0x06, 0x4C, 0x53, 0x44, 0x50, 0x01, 0x07, 0x51, 0x02, 0x00, 0x01, 0x00, 0x04,
        ];
        assert_eq!(parse_queries(&q2).unwrap(), vec![vec![0x0001, 0x0004]]);
    }

    #[test]
    fn announces_deletes_and_unicast_queries_are_no_queries() {
        assert!(parse_queries(&fixture_announce()).unwrap().is_empty());
        let delete = [
            0x06, 0x4C, 0x53, 0x44, 0x50, 0x01, 0x0E, 0x44, 0x06, 0x00, 0x00, 0x5E, 0x00, 0x53, 0x03, 0x02, 0x00, 0x01,
            0x00, 0x04,
        ];
        assert!(parse_queries(&delete).unwrap().is_empty());
        let unicast = [0x06, 0x4C, 0x53, 0x44, 0x50, 0x01, 0x05, 0x52, 0x01, 0xFF, 0xFF];
        assert!(parse_queries(&unicast).unwrap().is_empty());
    }

    #[test]
    fn rejects_garbage_and_never_panics() {
        assert!(parse_queries(b"not an lsdp packet at all").is_err());
        assert!(parse_queries(&fixture_announce()[..20]).is_err());
        let q = vec![
            0x06, 0x4C, 0x53, 0x44, 0x50, 0x01, 0x07, 0x51, 0x02, 0x00, 0x01, 0x00, 0x04,
        ];
        for p in [fixture_announce(), q] {
            for cut in 0..p.len() {
                let _ = parse_queries(&p[..cut]);
                let mut m = p.clone();
                m[cut] = m[cut].wrapping_add(1);
                let _ = parse_queries(&m);
            }
        }
    }

    #[test]
    fn a_player_service_without_a_port_gets_11000() {
        let c = config("node 02:00:00:00:00:01 10.0.0.5\n service player name=X\n").unwrap();
        assert_eq!(c.nodes[0].records[0].get("port"), Some("11000"));
    }

    #[test]
    fn rejects_what_would_mislead_a_controller() {
        let two =
            "node 02:00:00:00:00:01 10.0.0.5\n service player\nnode 02-00-00-00-00-01 10.0.0.6\n service player\n";
        assert!(config(two).is_err(), "the same node id twice");
        assert!(
            config("node 02:00:00:00:00:01 10.0.0.5\n").is_err(),
            "a node without services"
        );
        assert!(
            config("node auto 10.0.0.5\n service player\n").is_err(),
            "a made-up node id"
        );
        assert!(config("").is_err(), "nothing to announce");
        assert!(
            parse_config("node 02:00:00:00:00:01 10.0.0.5\n service player\n").is_err(),
            "no interface"
        );
        assert!(
            config("node 02:00:00:00:00:01 10.0.0.5\n service player name=\"Stue\n").is_err(),
            "open quote"
        );
    }

    #[test]
    fn comments_and_quotes() {
        let c = config("# players\nnode 02:00:00:00:00:01 10.0.0.5 # Stue\n service player name=\"A #1\"\n").unwrap();
        assert_eq!(c.nodes[0].records[0].get("name"), Some("A #1"));
        assert_eq!(c.nodes[0].addr, Ipv4Addr::new(10, 0, 0, 5));
    }

    #[test]
    fn a_node_too_big_for_one_message_is_split() {
        let mut big = String::from("node 02:00:00:00:00:09 10.0.0.9\n");
        for i in 0..8 {
            big.push_str(&format!(
                "  service 0x0001 name=\"Player number {i} with a deliberately long name\" port=1100{i}\n"
            ));
        }
        let pkt = encode_announce(&config(&big).unwrap().nodes[0]).unwrap();
        // Walk the messages by their length bytes: more than one, each an announce, none over 255 bytes.
        let (mut i, mut msgs) = (6, 0);
        while i < pkt.len() {
            assert_eq!(pkt[i + 1], MSG_ANNOUNCE);
            i += pkt[i] as usize;
            msgs += 1;
        }
        assert_eq!(i, pkt.len());
        assert!(msgs > 1);
        let long = format!(
            "node 02:00:00:00:00:09 10.0.0.9\n service 0x0001 name=\"{}\"\n",
            "x".repeat(250)
        );
        assert!(config(&long).is_err(), "a TXT value too long for any message");
    }

    #[test]
    fn ready_reaches_a_notify_socket_by_path_and_by_abstract_name() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let name = format!("lsdp-static-test-{}", std::process::id());
        let path = std::env::temp_dir().join(&name);
        let by_path = UnixDatagram::bind(&path).unwrap();
        let by_name = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
        // Sent before it is read, on this machine: a read finds it at once, or fails instead of waiting.
        for (sock, to) in [
            (&by_path, path.clone().into_os_string()),
            (&by_name, format!("@{name}").into()),
        ] {
            sock.set_nonblocking(true).unwrap();
            notify_ready(&to).unwrap();
            let mut buf = [0u8; 64];
            let n = sock.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"READY=1");
        }
        std::fs::remove_file(&path).unwrap();
        assert!(notify_ready(path.as_os_str()).is_err(), "no socket there");
    }

    #[test]
    fn the_pktinfo_message_has_the_c_layout() {
        // CMSG_SPACE(sizeof(struct in_pktinfo)) and sizeof(struct msghdr) for this target's word size.
        let w = std::mem::size_of::<usize>();
        let hdr = (w + 8).next_multiple_of(w);
        assert_eq!(std::mem::size_of::<PktInfoCmsg>(), hdr + 12usize.next_multiple_of(w));
        assert_eq!(std::mem::size_of::<MsgHdr>(), if w == 8 { 56 } else { 28 });
    }

    #[test]
    fn a_send_to_an_interface_that_is_gone_ends_the_program() {
        let gone = Iface {
            name: "gone".into(),
            index: u32::MAX, // no such interface
            addr: Ipv4Addr::new(192, 168, 201, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: Ipv4Addr::new(192, 168, 201, 255),
        };
        let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
        sock.set_broadcast(true).unwrap();
        let s = Serve {
            nodes: vec![],
            packets: vec![vec![0]],
            ifaces: vec![gone],
        };
        let job = Job {
            at: Instant::now(),
            node: 0,
            iface: 0,
        };
        let err = s.send(&sock, &job).unwrap_err();
        assert!(err.contains("interface gone (index 4294967295) is gone"), "{err}");
    }

    #[test]
    fn interfaces_contain_their_own_network_only() {
        let i = Iface {
            name: "lan".into(),
            index: 2,
            addr: Ipv4Addr::new(192, 168, 201, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: Ipv4Addr::new(192, 168, 201, 255),
        };
        assert!(i.contains(Ipv4Addr::new(192, 168, 201, 77)));
        assert!(!i.contains(Ipv4Addr::new(192, 168, 205, 77)));
        assert!(!i.contains(Ipv4Addr::UNSPECIFIED));
    }
}
