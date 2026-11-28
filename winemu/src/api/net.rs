//! Network layer (Winsock, WinINet, WinHTTP, URLMon, DNS): nothing leaves the emulator. Every
//! host, URL, endpoint and payload is recorded as an IOC and the sample gets a plausible fake reply.
//! Also: CRT string/memory exports of ntdll.
use super::kernel::{f, r, t};
use super::{format, trunc, va_from, va_list, R, H};
use crate::emu::*;
use std::collections::HashMap;

macro_rules! reg { ($m:ident; $($n:literal => $f:expr),* $(,)?) => { $( $m.insert($n, $f as H); )* } }

// Public-looking range: "did the name resolve to a private/loopback address?" is a sinkhole/sandbox check.
pub const FAKE_BASE: u32 = u32::from_be_bytes([34, 117, 0, 10]);
fn fake_ip(e: &mut Emu, host: &str) -> u32 {
    if let Some(ip) = parse_ipv4(host) { return ip; }
    let n = e.fake_ips.len() as u32;
    *e.fake_ips.entry(host.to_lowercase()).or_insert(FAKE_BASE + n)
}
/// Order (0-based) in which `host` was first resolved, stable across runs of a deterministic sample.
pub fn host_index(e: &Emu, host: &str) -> Option<u32> { e.fake_ips.get(&host.to_lowercase()).map(|ip| ip - FAKE_BASE) }

/// Names that must not resolve: by name (`--nx-hosts`), or by first-resolution order (the
/// evasion re-run makes the host a sample probed right before quitting NXDOMAIN, whatever it is
/// called this time, since "does a made-up domain resolve?" is a common sandbox check).
pub static NX: std::sync::Mutex<(Vec<String>, Vec<u32>)> = std::sync::Mutex::new((vec![], vec![]));
/// Probe names identified in earlier passes. A host of the same shape (a re-roll of the same random
/// probe, e.g. by a relaunched copy) is NXDOMAIN too.
pub static PROBES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(vec![]);
/// Same length, same TLD, and a shared prefix of at least 3 chars: `blank8bekd.in` ~ `blankthkmo.in`.
fn probe_like(p: &str, h: &str) -> bool {
    let (p, h) = (p.to_lowercase(), h.to_lowercase());
    let tld = |s: &str| s.rsplit('.').next().unwrap_or("").to_string();
    let common = p.bytes().zip(h.bytes()).take_while(|(a, b)| a == b).count();
    p.len() == h.len() && tld(&p) == tld(&h) && common >= 3 && common < p.len().saturating_sub(tld(&p).len() + 1) || p == h
}
#[test]
fn probe_shape() {
    assert!(probe_like("blank8bekd.in", "blankthkmo.in"));
    assert!(!probe_like("blank8bekd.in", "ipinfo.io"));
    assert!(!probe_like("httpbin.org", "httpbin.com"));
    assert!(probe_like("x.in", "x.in"));
}
fn ip_str(ip: u32) -> String { let b = ip.to_be_bytes(); format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]) }
fn parse_ipv4(s: &str) -> Option<u32> {
    let p: Vec<u8> = s.split('.').map(|x| x.parse().ok()).collect::<Option<Vec<_>>>()?;
    (p.len() == 4).then(|| u32::from_be_bytes([p[0], p[1], p[2], p[3]]))
}
fn host_of_ip(e: &Emu, ip: u32) -> Option<String> { e.fake_ips.iter().find(|(_, v)| **v == ip).map(|(k, _)| k.clone()) }

fn resolve_note(e: &mut Emu, host: &str) -> u32 {
    if host.is_empty() { return 0; }
    if parse_ipv4(host).is_none() { e.ioc("host", host.to_string()); } else { e.ioc("endpoint", host.to_string()); }
    let ip = fake_ip(e, host);
    let nx = NX.lock().unwrap();
    if parse_ipv4(host).is_none() && (nx.0.iter().any(|h| h.eq_ignore_ascii_case(host)) || nx.1.contains(&(ip - FAKE_BASE)) || PROBES.lock().unwrap().iter().any(|p| probe_like(p, host))) {
        drop(nx);
        e.logln(&format!("  [resolve {host} -> NXDOMAIN]"));
        e.set_last_error(11001);
        return 0;
    }
    if parse_ipv4(host).is_none() { e.iocs.last_net_host = host.to_lowercase(); }
    ip
}

fn sockaddr(e: &mut Emu, a: u64) -> String {
    let fam = e.r16(a);
    let port = u16::from_be(e.r16(a + 2));
    match fam {
        2 => { let ip = u32::from_be(e.r32(a + 4)); let name = host_of_ip(e, ip).map_or(String::new(), |h| format!(" ({h})")); format!("{}:{port}{name}", ip_str(ip)) }
        23 => { let b = e.read(a + 8, 16).unwrap_or_default(); format!("[{}]:{port}", b.chunks(2).map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]]))).collect::<Vec<_>>().join(":")) }
        _ => format!("family {fam}"),
    }
}

fn save_blob(e: &mut Emu, tag: &str, d: &[u8]) -> String {
    let n = e.iocs.sent.len();
    let p = format!("{}/files/net_{n:03}_{tag}.bin", e.out_dir);
    let _ = std::fs::write(&p, d);
    p
}

/// Inspect raw bytes going to a socket: TLS ClientHello SNI. (HTTP requests are parsed whole by peer.rs.)
fn sniff(e: &mut Emu, d: &[u8], _peer: &str) {
    if d.len() > 43 && d[0] == 0x16 && d[5] == 1 {
        if let Some(sni) = tls_sni(d) { e.ioc("host", sni.clone()); e.logln(&format!("  [TLS ClientHello SNI {sni}]")); }
    }
}
/// getsockopt values for a connected TCP socket.
// shortcut: assumes every socket is SOCK_STREAM; track the socket() type if a UDP sample queries SO_TYPE.
fn sockopt(level: u32, opt: u32) -> u32 {
    match (level, opt) {
        (0xffff, 0x1008) => 1,               // SO_TYPE: SOCK_STREAM
        (0xffff, 0x1001 | 0x1002) => 65536,  // SO_SNDBUF / SO_RCVBUF
        (0xffff, 0x0008) => 1,               // SO_KEEPALIVE
        _ => 0,                              // SO_ERROR and the rest: no error / off
    }
}
pub fn tls_sni(d: &[u8]) -> Option<String> {
    let mut p = 5 + 4 + 2 + 32;
    p += 1 + *d.get(p)? as usize;
    p += 2 + u16::from_be_bytes([*d.get(p)?, *d.get(p + 1)?]) as usize;
    p += 1 + *d.get(p)? as usize;
    let end = p + 2 + u16::from_be_bytes([*d.get(p)?, *d.get(p + 1)?]) as usize;
    p += 2;
    while p + 4 <= end.min(d.len()) {
        let (ty, len) = (u16::from_be_bytes([d[p], d[p + 1]]), u16::from_be_bytes([d[p + 2], d[p + 3]]) as usize);
        if ty == 0 { let n = u16::from_be_bytes([*d.get(p + 7)?, *d.get(p + 8)?]) as usize; return Some(String::from_utf8_lossy(d.get(p + 9..p + 9 + n)?).into_owned()); }
        p += 4 + len;
    }
    None
}

pub fn sent_pub(e: &mut Emu, what: &str, d: &[u8]) { sent(e, what, d) }
fn sent(e: &mut Emu, what: &str, d: &[u8]) {
    if d.is_empty() { return; }
    let file = save_blob(e, what, d);
    let preview: String = d.iter().take(300).map(|&c| if (0x20..0x7f).contains(&c) || c == b'\n' { c as char } else { '.' }).collect();
    e.iocs.sent.push(format!("{what}: {} bytes -> {file}", d.len()));
    e.logln(&format!("  >> IOC sent ({what}, {} bytes): {}", d.len(), trunc(&preview.replace('\n', "\\n"), 300)));
}

fn crack(url: &str) -> (String, String, u16, String, bool) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let secure = scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss");
    let (hostport, path) = match rest.find('/') { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "/") };
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    let (host, port) = match hostport.rsplit_once(':') { Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse().unwrap()), _ => (hostport, if secure { 443 } else { 80 }) };
    (scheme.to_string(), host.to_string(), port, path.to_string(), secure)
}

fn url_components(e: &mut Emu, url_ptr: u64, len: u64, uc: u64, w: bool) -> R {
    let url = if len == 0 { e.sa(url_ptr, w) } else if w { e.wstr_n(url_ptr, len as usize) } else { e.cstr(url_ptr).chars().take(len as usize).collect() };
    e.ioc("url", url.clone());
    let (scheme, host, port, path, secure) = crack(&url);
    let (path, extra) = match path.find(['?', '#']) { Some(i) => (path[..i].to_string(), path[i..].to_string()), None => (path, String::new()) };
    let cs = if w { 2 } else { 1 };
    let off = |s: &str| -> u64 { let i = url.find(s).unwrap_or(0); if w { url[..i].encode_utf16().count() as u64 * 2 } else { i as u64 } };
    let o = if e.x86 { [(4u64, 8u64), (16, 20), (28, 32), (36, 40), (44, 48), (52, 56)] } else { [(8, 16), (24, 32), (40, 48), (56, 64), (72, 80), (88, 96)] };
    let vals = [scheme.clone(), host.clone(), String::new(), String::new(), path.clone(), extra.clone()];
    for ((pp, lp), val) in o.into_iter().zip(vals) {
        let (p, l) = (e.rp(uc + pp), e.r32(uc + lp));
        let n = if w { val.encode_utf16().count() } else { val.len() } as u32;
        if p != 0 && l != 0 { e.put_s(p, l as u64, &val, w); e.w32(uc + lp, n); }
        else if l != 0 { let at = if val.is_empty() { 0 } else { url_ptr + off(&val) }; e.wp(uc + pp, at); e.w32(uc + lp, n); }
        let _ = cs;
    }
    let (sch, prt) = if e.x86 { (12, 24) } else { (20, 36) };
    e.w32(uc + sch, if secure { 2 } else { 1 });
    e.w16(uc + prt, port);
    t()
}

fn net_handle(e: &mut Emu, kind: &'static str, info: String) -> u64 { e.new_handle(Obj::Net { kind, info }) }
fn net_info(e: &Emu, h: u64) -> String { match e.handles.get(&h) { Some(Obj::Net { info, .. }) => info.clone(), _ => String::new() } }

fn http_send(e: &mut Emu, h: u64, headers: String, body: Vec<u8>) {
    let info = net_info(e, h);
    e.ioc("http", format!("{info}{}", if headers.trim().is_empty() { String::new() } else { format!(" headers: {}", headers.trim().replace("\r\n", " | ")) }));
    if let Some(u) = info.split_whitespace().nth(1) { e.ioc("url", u.to_string()); }
    sent(e, "http_body", &body);
}

fn addrinfo(e: &mut Emu, node: &str, svc: &str, out: u64, w: bool, ex: bool) -> u64 {
    let ip = resolve_note(e, node);
    if ip == 0 && !node.is_empty() { return 11001; }
    let port: u16 = svc.parse().unwrap_or(match svc { "https" => 443, "http" => 80, _ => 0 });
    if !svc.is_empty() { e.logln(&format!("  [resolve {node}:{svc} -> {}]", ip_str(ip))); }
    let sa = e.heap_alloc(16, true);
    e.w16(sa, 2); e.w16(sa + 2, port.to_be()); e.w32(sa + 4, ip.to_be());
    let ai = e.heap_alloc(80, true);
    let ps = e.ps();
    e.w32(ai + 4, 2); e.w32(ai + 8, 1); e.w32(ai + 12, 6); e.wp(ai + 16, 16);
    let cn = if w { e.misc_wstr(node) } else { e.misc_cstr(node) };
    e.wp(ai + 16 + ps, cn); e.wp(ai + 16 + 2 * ps, sa);
    if ex { e.wp(ai + 16 + 6 * ps, 0); } else { e.wp(ai + 16 + 3 * ps, 0); }
    e.wp(out, ai);
    0
}

fn hostent(e: &mut Emu, name: &str) -> u64 {
    let ip = resolve_note(e, name);
    if ip == 0 { return 0; }
    let h = e.heap_alloc(64, true);
    let ipb = e.heap_alloc(8, true);
    e.w32(ipb, ip.to_be());
    let list = e.heap_alloc(16, true);
    e.wp(list, ipb);
    let nm = e.misc_cstr(name);
    let al = e.heap_alloc(8, true);
    let ps = e.ps();
    e.wp(h, nm); e.wp(h + ps, al); e.w16(h + 2 * ps, 2); e.w16(h + 2 * ps + 2, 4); e.wp(h + e.o(24, 12), list);
    h
}

/// DnsQuery_A/W/UTF8: the same answer as gethostbyname/getaddrinfo, so the two resolver paths cannot disagree.
fn dns_query(e: &mut Emu, w: bool) -> R {
    let (n, ty, out) = (e.s(0, w), e.arg(1) as u16, e.arg(4));
    let ip = resolve_note(e, &n);
    if ip == 0 { return r(9003); } // DNS_ERROR_RCODE_NAME_ERROR
    if ty != 1 { return r(9501); } // DNS_INFO_NO_RECORDS: only A records exist here
    let rec = e.heap_alloc(64, true);
    let nm = if w { e.misc_wstr(&n) } else { e.misc_cstr(&n) };
    let d = if e.x86 { 8 } else { 0 };
    e.wp(rec + 8 - d / 2, nm); e.w16(rec + 16 - d, 1); e.w16(rec + 18 - d, 4);
    e.w32(rec + 20 - d, 1 | if w { 1 << 3 } else { 3 << 3 }); // answer section, unicode/ansi name
    e.w32(rec + 24 - d, 300); e.w32(rec + 32 - d, ip.to_be());
    if out != 0 { e.wp(out, rec); }
    r(0)
}

/// IcmpSendEcho: every address answers (a failed ping reads as "no internet" to some samples).
fn icmp_echo(e: &mut Emu) -> R {
    let (ip, data, n, buf, size) = (u32::from_be(e.arg(1) as u32), e.arg(2), e.arg(3) as u16, e.arg(5), e.arg(6));
    e.ioc("endpoint", format!("icmp {}", ip_str(ip)));
    let ps = e.ps();
    let (opt, sz) = (16 + ps, if e.x86 { 28 } else { 40 });
    if buf == 0 || size < sz + n as u64 { e.set_last_error(122); return r(0); }
    let d = e.read(data, n as usize).unwrap_or_default();
    e.w32(buf, ip.to_be()); e.w32(buf + 4, 0); e.w32(buf + 8, 12); e.w16(buf + 12, n); e.w16(buf + 14, 0);
    e.wp(buf + 16, buf + sz); e.write(buf + opt, &[64, 0, 0, 0]); e.wp(buf + sz - ps, 0); e.write(buf + sz, &d);
    r(1)
}

pub fn register(m: &mut HashMap<&'static str, H>) {
    // ---- winsock
    reg!(m;
        "WSAStartup" => |e: &mut Emu| { let p = e.arg(1); if p != 0 { let n = e.o(408, 400); e.write(p, &vec![0; n as usize]); e.w16(p, 0x202); e.w16(p + 2, 0x202); } r(0) },
        "WSACleanup" => |_e: &mut Emu| r(0), "WSAGetLastError" => |e: &mut Emu| r(e.last_error() as u64), "WSASetLastError" => |e: &mut Emu| { let v = e.arg(0) as u32; e.set_last_error(v); r(0) },
        "socket" => |e: &mut Emu| r(e.new_handle(Obj::Socket { peer: String::new() })),
        "WSASocketA" => |e: &mut Emu| r(e.new_handle(Obj::Socket { peer: String::new() })), "WSASocketW" => |e: &mut Emu| r(e.new_handle(Obj::Socket { peer: String::new() })),
        "closesocket" => |e: &mut Emu| { let s = e.arg(0); e.handles.remove(&s); e.peers.remove(&s); r(0) }, "shutdown" => |_e: &mut Emu| r(0),
        "connect" => |e: &mut Emu| { let (s, a) = (e.arg(0), e.arg(1)); let p = sockaddr(e, a); e.ioc("endpoint", p.clone()); if let Some(Obj::Socket { peer }) = e.handles.get_mut(&s) { *peer = p; } r(0) },
        "WSAConnect" => |e: &mut Emu| { let (s, a) = (e.arg(0), e.arg(1)); let p = sockaddr(e, a); e.ioc("endpoint", p.clone()); if let Some(Obj::Socket { peer }) = e.handles.get_mut(&s) { *peer = p; } r(0) },
        "WSAConnectByNameA" => |e: &mut Emu| { let (n, sv) = (e.s(1, false), e.s(2, false)); if resolve_note(e, &n) == 0 { return f(); } e.ioc("endpoint", format!("{n}:{sv}")); t() },
        "WSAConnectByNameW" => |e: &mut Emu| { let (n, sv) = (e.s(1, true), e.s(2, true)); if resolve_note(e, &n) == 0 { return f(); } e.ioc("endpoint", format!("{n}:{sv}")); t() },
        "send" => |e: &mut Emu| { let (s, b, n) = (e.arg(0), e.arg(1), e.arg(2)); let d = e.read(b, n as usize).unwrap_or_default(); let peer = match e.handles.get(&s) { Some(Obj::Socket { peer }) => peer.clone(), _ => String::new() }; sniff(e, &d, &peer); sent(e, "send", &d); super::peer::on_send(e, s, &peer, &d); r(n) },
        "sendto" => |e: &mut Emu| { let (b, n, a) = (e.arg(1), e.arg(2), e.arg(4)); let d = e.read(b, n as usize).unwrap_or_default(); if a != 0 { let p = sockaddr(e, a); e.ioc("endpoint", format!("udp {p}")); } sent(e, "sendto", &d); r(n) },
        "WSASend" => |e: &mut Emu| { let (s, bufs, cnt, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let mut d = vec![]; for i in 0..cnt.min(16) { let ps = e.ps(); let (l, p) = (e.r32(bufs + 2 * ps * i), e.rp(bufs + 2 * ps * i + ps)); d.extend(e.read(p, l as usize).unwrap_or_default()); } let peer = match e.handles.get(&s) { Some(Obj::Socket { peer }) => peer.clone(), _ => String::new() }; sniff(e, &d, &peer); sent(e, "wsasend", &d); super::peer::on_send(e, s, &peer, &d); if out != 0 { e.w32(out, d.len() as u32); } r(0) },
        "recv" => |e: &mut Emu| { let (s, b, n) = (e.arg(0), e.arg(1), e.arg(2)); let d = super::peer::on_recv(e, s, n as usize); if d.is_empty() { e.logln("  [recv -> connection closed]"); } e.write(b, &d); r(d.len() as u64) }, "recvfrom" => |_e: &mut Emu| r(0),
        "WSARecv" => |e: &mut Emu| { let (s, bufs, cnt, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let mut total = 0u64; for i in 0..cnt.min(16) { let ps = e.ps(); let (l, p) = (e.r32(bufs + 2 * ps * i), e.rp(bufs + 2 * ps * i + ps)); let d = super::peer::on_recv(e, s, l as usize); e.write(p, &d); total += d.len() as u64; if (d.len() as u32) < l { break; } } if out != 0 { e.w32(out, total as u32); } r(0) },
        "select" => |_e: &mut Emu| r(1), "WSAPoll" => |e: &mut Emu| { let (p, n) = (e.arg(0), e.arg(1)); let ps = e.ps(); for i in 0..n.min(64) { let ev = e.r16(p + 2 * ps * i + ps); e.w16(p + 2 * ps * i + ps + 2, ev & 0x0110 | 0x2); } r(n) },
        "setsockopt" => |_e: &mut Emu| r(0), "getsockopt" => |e: &mut Emu| { let (lvl, opt, v, l) = (e.arg(1) as u32, e.arg(2) as u32, e.arg(3), e.arg(4)); let val = sockopt(lvl, opt); if v != 0 { e.w32(v, val); } if l != 0 { e.w32(l, 4); } r(0) },
        "ioctlsocket" => |e: &mut Emu| { let (s, c, p) = (e.arg(0), e.arg(1) as u32, e.arg(2)); if c == 0x4004_667f && p != 0 { let n = super::peer::pending(e, s) as u32; e.w32(p, n); } r(0) }, // FIONREAD
        "WSAIoctl" => |e: &mut Emu| { e.set_last_error(10045); r(u64::MAX) }, "WSAEventSelect" => |_e: &mut Emu| r(0),
        "WSACreateEvent" => |e: &mut Emu| r(e.new_handle(Obj::Event { set: true, manual: true, name: String::new() })), "WSACloseEvent" => |_e: &mut Emu| t(),
        "WSAWaitForMultipleEvents" => |_e: &mut Emu| r(0), "WSAEnumNetworkEvents" => |e: &mut Emu| { let p = e.arg(2); e.write(p, &[0; 44]); e.w32(p, 0x20); r(0) },
        "bind" => |e: &mut Emu| { let a = e.arg(1); let p = sockaddr(e, a); e.logln(&format!("  [bind {p}]")); r(0) },
        "listen" => |e: &mut Emu| { e.note("listening socket (backdoor/bind shell?)".into()); r(0) },
        "accept" => |e: &mut Emu| { e.set_last_error(10035); r(u64::MAX) }, "WSAAccept" => |e: &mut Emu| { e.set_last_error(10035); r(u64::MAX) },
        "getpeername" => |e: &mut Emu| { let a = e.arg(1); let b = FAKE_BASE.to_be_bytes(); e.write(a, &[2, 0, 1, 187, b[0], b[1], b[2], b[3], 0, 0, 0, 0, 0, 0, 0, 0]); r(0) },
        "getsockname" => |e: &mut Emu| { let a = e.arg(1); e.write(a, &[2, 0, 0xc3, 0x50, 192, 168, 1, 23, 0, 0, 0, 0, 0, 0, 0, 0]); r(0) },
        "gethostname" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); e.put_s(b, n, "DESKTOP-7Q3K2LM", false); r(0) },
        "GetHostNameW" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); e.put_s(b, n, "DESKTOP-7Q3K2LM", true); r(0) },
        "gethostbyname" => |e: &mut Emu| { let n = e.s(0, false); r(hostent(e, &n)) },
        "gethostbyaddr" => |e: &mut Emu| r(hostent(e, "unknown.host")),
        "getaddrinfo" => |e: &mut Emu| { let (n, s, out) = (e.s(0, false), e.s(1, false), e.arg(3)); r(addrinfo(e, &n, &s, out, false, false)) },
        "GetAddrInfoW" => |e: &mut Emu| { let (n, s, out) = (e.s(0, true), e.s(1, true), e.arg(3)); r(addrinfo(e, &n, &s, out, true, false)) },
        "GetAddrInfoExW" => |e: &mut Emu| { let (n, s, out) = (e.s(0, true), e.s(1, true), e.arg(6)); r(addrinfo(e, &n, &s, out, true, true)) },
        "GetAddrInfoExA" => |e: &mut Emu| { let (n, s, out) = (e.s(0, false), e.s(1, false), e.arg(6)); r(addrinfo(e, &n, &s, out, false, true)) },
        "freeaddrinfo" => |_e: &mut Emu| r(0), "FreeAddrInfoW" => |_e: &mut Emu| r(0), "FreeAddrInfoExW" => |_e: &mut Emu| r(0), "FreeAddrInfoEx" => |_e: &mut Emu| r(0),
        "getnameinfo" => |_e: &mut Emu| r(11001), "GetNameInfoW" => |_e: &mut Emu| r(11001),
        "inet_addr" => |e: &mut Emu| { let s = e.s(0, false); r(parse_ipv4(&s).map_or(0xffff_ffff, |ip| ip.to_be() as u64)) },
        "inet_ntoa" => |e: &mut Emu| { let ip = u32::from_be(e.arg(0) as u32); let s = ip_str(ip); r(e.misc_cstr(&s)) },
        "inet_pton" => |e: &mut Emu| { let (fam, s, d) = (e.arg(0), e.s(1, false), e.arg(2)); if fam != 2 { return r(0); } match parse_ipv4(&s) { Some(ip) => { e.w32(d, ip.to_be()); r(1) } None => r(0) } },
        "InetPtonW" => |e: &mut Emu| { let (fam, s, d) = (e.arg(0), e.s(1, true), e.arg(2)); if fam != 2 { return r(0); } match parse_ipv4(&s) { Some(ip) => { e.w32(d, ip.to_be()); r(1) } None => r(0) } },
        "inet_ntop" => |e: &mut Emu| { let (src, d, n) = (e.arg(1), e.arg(2), e.arg(3)); let ip = u32::from_be(e.r32(src)); let s = ip_str(ip); e.put_s(d, n, &s, false); r(d) },
        "htons" => |e: &mut Emu| r((e.arg(0) as u16).swap_bytes() as u64), "ntohs" => |e: &mut Emu| r((e.arg(0) as u16).swap_bytes() as u64),
        "htonl" => |e: &mut Emu| r((e.arg(0) as u32).swap_bytes() as u64), "ntohl" => |e: &mut Emu| r((e.arg(0) as u32).swap_bytes() as u64),
        "__WSAFDIsSet" => |_e: &mut Emu| r(1),
    );
    // ---- WinINet
    reg!(m;
        "InternetOpenA" => |e: &mut Emu| { let a = e.s(0, false); if !a.is_empty() { e.ioc("ua", a.clone()); } r(net_handle(e, "session", a)) },
        "InternetOpenW" => |e: &mut Emu| { let a = e.s(0, true); if !a.is_empty() { e.ioc("ua", a.clone()); } r(net_handle(e, "session", a)) },
        "InternetConnectA" => |e: &mut Emu| { let (h, p) = (e.s(1, false), e.arg(2) as u16); resolve_note(e, &h); e.ioc("endpoint", format!("{h}:{p}")); r(net_handle(e, "connect", format!("{h}:{p}"))) },
        "InternetConnectW" => |e: &mut Emu| { let (h, p) = (e.s(1, true), e.arg(2) as u16); resolve_note(e, &h); e.ioc("endpoint", format!("{h}:{p}")); r(net_handle(e, "connect", format!("{h}:{p}"))) },
        "HttpOpenRequestA" => |e: &mut Emu| { let (c, v, p, fl) = (e.arg(0), e.s(1, false), e.s(2, false), e.arg(6)); open_req(e, c, &v, &p, fl & 0x80_0000 != 0) },
        "HttpOpenRequestW" => |e: &mut Emu| { let (c, v, p, fl) = (e.arg(0), e.s(1, true), e.s(2, true), e.arg(6)); open_req(e, c, &v, &p, fl & 0x80_0000 != 0) },
        "HttpSendRequestA" => |e: &mut Emu| { let (h, hd, hl, b, bl) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let hs = if hl as u32 == u32::MAX || hl == 0 { e.cstr(hd) } else { e.cstr(hd).chars().take(hl as usize).collect() }; let body = e.read(b, bl as usize).unwrap_or_default(); http_send(e, h, hs, body); t() },
        "HttpSendRequestW" => |e: &mut Emu| { let (h, hd, hl, b, bl) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let hs = if hl as u32 == u32::MAX || hl == 0 { e.wstr(hd) } else { e.wstr_n(hd, hl as usize) }; let body = e.read(b, bl as usize).unwrap_or_default(); http_send(e, h, hs, body); t() },
        "HttpSendRequestExA" => |e: &mut Emu| { let h = e.arg(0); http_send(e, h, String::new(), vec![]); t() }, "HttpSendRequestExW" => |e: &mut Emu| { let h = e.arg(0); http_send(e, h, String::new(), vec![]); t() },
        "HttpEndRequestA" => |_e: &mut Emu| t(), "HttpEndRequestW" => |_e: &mut Emu| t(),
        "InternetWriteFile" => |e: &mut Emu| { let (b, n, out) = (e.arg(1), e.arg(2), e.arg(3)); let d = e.read(b, n as usize).unwrap_or_default(); sent(e, "inet_write", &d); if out != 0 { e.w32(out, n as u32); } t() },
        "HttpAddRequestHeadersA" => |e: &mut Emu| { let s = e.s(1, false); e.logln(&format!("  [http header {}]", s.trim())); t() },
        "HttpAddRequestHeadersW" => |e: &mut Emu| { let s = e.s(1, true); e.logln(&format!("  [http header {}]", s.trim())); t() },
        "InternetOpenUrlA" => |e: &mut Emu| { let (u, hd) = (e.s(1, false), e.s(2, false)); open_url(e, &u, &hd) },
        "InternetOpenUrlW" => |e: &mut Emu| { let (u, hd) = (e.s(1, true), e.s(2, true)); open_url(e, &u, &hd) },
        "InternetReadFile" => |e: &mut Emu| { let out = e.arg(3); e.w32(out, 0); t() },
        "InternetReadFileExA" => |e: &mut Emu| { let p = e.arg(1); let o = p + e.o(0x28, 0x18); e.w32(o, 0); t() }, "InternetReadFileExW" => |e: &mut Emu| { let p = e.arg(1); let o = p + e.o(0x28, 0x18); e.w32(o, 0); t() },
        "InternetQueryDataAvailable" => |e: &mut Emu| { let p = e.arg(1); if p != 0 { e.w32(p, 0); } t() },
        "HttpQueryInfoA" => |e: &mut Emu| query_info(e, false), "HttpQueryInfoW" => |e: &mut Emu| query_info(e, true),
        "InternetCloseHandle" => |e: &mut Emu| { let h = e.arg(0); e.handles.remove(&h); t() },
        "InternetSetOptionA" => |_e: &mut Emu| t(), "InternetSetOptionW" => |_e: &mut Emu| t(), "InternetQueryOptionA" => |_e: &mut Emu| f(), "InternetQueryOptionW" => |_e: &mut Emu| f(),
        "InternetSetStatusCallback" => |_e: &mut Emu| r(0), "InternetSetStatusCallbackA" => |_e: &mut Emu| r(0), "InternetSetStatusCallbackW" => |_e: &mut Emu| r(0),
        "InternetCrackUrlA" => |e: &mut Emu| { let (u, l, uc) = (e.arg(0), e.arg(1), e.arg(3)); url_components(e, u, l, uc, false) },
        "InternetCrackUrlW" => |e: &mut Emu| { let (u, l, uc) = (e.arg(0), e.arg(1), e.arg(3)); url_components(e, u, l, uc, true) },
        "WinHttpCrackUrl" => |e: &mut Emu| { let (u, l, uc) = (e.arg(0), e.arg(1), e.arg(3)); url_components(e, u, l, uc, true) },
        "InternetGetConnectedState" => |e: &mut Emu| { let p = e.arg(0); if p != 0 { e.w32(p, 0x12); } t() },
        "InternetGetConnectedStateExW" => |e: &mut Emu| { let p = e.arg(0); if p != 0 { e.w32(p, 0x12); } t() },
        "InternetCheckConnectionA" => |e: &mut Emu| { let u = e.s(0, false); e.ioc("url", u); t() }, "InternetCheckConnectionW" => |e: &mut Emu| { let u = e.s(0, true); e.ioc("url", u); t() },
        "InternetAttemptConnect" => |_e: &mut Emu| r(0), "DeleteUrlCacheEntryA" => |_e: &mut Emu| t(), "DeleteUrlCacheEntryW" => |_e: &mut Emu| t(),
        "InternetGetCookieA" => |_e: &mut Emu| f(), "InternetGetCookieW" => |_e: &mut Emu| f(), "InternetSetCookieA" => |_e: &mut Emu| t(), "InternetSetCookieW" => |_e: &mut Emu| t(),
        "ObtainUserAgentString" => |e: &mut Emu| { let (b, pn) = (e.arg(1), e.arg(2)); let n = e.r32(pn) as u64; e.put_s(b, n, "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 10.0)", false); r(0) },
    );
    // ---- WinHTTP
    reg!(m;
        "WinHttpOpen" => |e: &mut Emu| { let a = e.s(0, true); if !a.is_empty() { e.ioc("ua", a.clone()); } r(net_handle(e, "session", a)) },
        "WinHttpConnect" => |e: &mut Emu| { let (h, p) = (e.s(1, true), e.arg(2) as u16); resolve_note(e, &h); e.ioc("endpoint", format!("{h}:{p}")); r(net_handle(e, "connect", format!("{h}:{p}"))) },
        "WinHttpOpenRequest" => |e: &mut Emu| { let (c, v, p, fl) = (e.arg(0), e.s(1, true), e.s(2, true), e.arg(6)); open_req(e, c, &v, &p, fl & 0x80_0000 != 0) },
        "WinHttpSendRequest" => |e: &mut Emu| { let (h, hd, hl, b, bl) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let hs = if hd == 0 { String::new() } else if hl as u32 == u32::MAX || hl == 0 { e.wstr(hd) } else { e.wstr_n(hd, hl as usize) }; let body = e.read(b, bl as usize).unwrap_or_default(); http_send(e, h, hs, body); t() },
        "WinHttpWriteData" => |e: &mut Emu| { let (b, n, out) = (e.arg(1), e.arg(2), e.arg(3)); let d = e.read(b, n as usize).unwrap_or_default(); sent(e, "winhttp_write", &d); if out != 0 { e.w32(out, n as u32); } t() },
        "WinHttpReceiveResponse" => |_e: &mut Emu| t(),
        "WinHttpQueryHeaders" => |e: &mut Emu| { let (lv, b, pl) = (e.arg(1) as u32, e.arg(3), e.arg(4)); if lv & 0xffff == 19 { if lv & 0x2000_0000 != 0 { e.w32(b, 200); e.w32(pl, 4); } else { let cap = e.r32(pl) as u64 / 2; e.put_s(b, cap, "200", true); e.w32(pl, 6); } return t(); } e.set_last_error(12150); f() },
        "WinHttpQueryDataAvailable" => |e: &mut Emu| { let p = e.arg(1); if p != 0 { e.w32(p, 0); } t() },
        "WinHttpReadData" => |e: &mut Emu| { let p = e.arg(3); if p != 0 { e.w32(p, 0); } t() },
        "WinHttpAddRequestHeaders" => |e: &mut Emu| { let s = e.s(1, true); e.logln(&format!("  [http header {}]", s.trim())); t() },
        "WinHttpSetOption" => |_e: &mut Emu| t(), "WinHttpQueryOption" => |_e: &mut Emu| f(), "WinHttpSetTimeouts" => |_e: &mut Emu| t(), "WinHttpSetStatusCallback" => |_e: &mut Emu| r(0),
        "WinHttpCloseHandle" => |e: &mut Emu| { let h = e.arg(0); e.handles.remove(&h); t() },
        "WinHttpGetIEProxyConfigForCurrentUser" => |e: &mut Emu| { let p = e.arg(0); let n = e.o(32, 16); e.write(p, &vec![0; n as usize]); t() }, "WinHttpGetProxyForUrl" => |_e: &mut Emu| f(),
        "WinHttpDetectAutoProxyConfigUrl" => |_e: &mut Emu| f(), "WinHttpCheckPlatform" => |_e: &mut Emu| t(), "WinHttpSetCredentials" => |_e: &mut Emu| t(),
        "WinHttpWebSocketCompleteUpgrade" => |e: &mut Emu| { let h = e.arg(0); let i = net_info(e, h); e.ioc("http", format!("websocket upgrade {i}")); r(net_handle(e, "ws", i)) },
        "WinHttpWebSocketSend" => |e: &mut Emu| { let (b, n) = (e.arg(2), e.arg(3)); let d = e.read(b, n as usize).unwrap_or_default(); sent(e, "websocket", &d); r(0) },
        "WinHttpWebSocketReceive" => |_e: &mut Emu| r(12030), "WinHttpWebSocketClose" => |_e: &mut Emu| r(0),
        "URLDownloadToFileA" => |e: &mut Emu| { let (u, p) = (e.s(1, false), e.s(2, false)); download(e, &u, &p) },
        "URLDownloadToFileW" => |e: &mut Emu| { let (u, p) = (e.s(1, true), e.s(2, true)); download(e, &u, &p) },
        "URLDownloadToCacheFileA" => |e: &mut Emu| { let u = e.s(1, false); e.ioc("url", u); r(0x800C_0005) },
        "URLDownloadToCacheFileW" => |e: &mut Emu| { let u = e.s(1, true); e.ioc("url", u); r(0x800C_0005) },
        "URLOpenBlockingStreamA" => |e: &mut Emu| { let u = e.s(1, false); e.ioc("url", u); r(0x800C_0005) },
        "URLOpenBlockingStreamW" => |e: &mut Emu| { let u = e.s(1, true); e.ioc("url", u); r(0x800C_0005) },
        "DnsQuery_A" => |e: &mut Emu| dns_query(e, false), "DnsQuery_W" => |e: &mut Emu| dns_query(e, true),
        "DnsQuery_UTF8" => |e: &mut Emu| dns_query(e, false), "DnsQueryEx" => |_e: &mut Emu| r(9003), "DnsFree" => |_e: &mut Emu| r(0),
        "DnsRecordListFree" => |_e: &mut Emu| r(0),
        "IcmpCreateFile" => |e: &mut Emu| r(e.new_handle(Obj::Other("icmp".into()))), "IcmpSendEcho" => icmp_echo,
    );
    // ---- ntdll-exported CRT functions (samples importing them from ntdll get these)
    reg!(m;
        "memcpy" => |e: &mut Emu| { let (d, s, n) = (e.arg(0), e.arg(1), e.arg(2)); let b = e.read(s, n as usize).unwrap_or_default(); e.write(d, &b); r(d) },
        "memmove" => |e: &mut Emu| { let (d, s, n) = (e.arg(0), e.arg(1), e.arg(2)); let b = e.read(s, n as usize).unwrap_or_default(); e.write(d, &b); r(d) },
        "RtlCopyMemory" => |e: &mut Emu| { let (d, s, n) = (e.arg(0), e.arg(1), e.arg(2)); let b = e.read(s, n as usize).unwrap_or_default(); e.write(d, &b); r(d) },
        "RtlMoveMemory" => |e: &mut Emu| { let (d, s, n) = (e.arg(0), e.arg(1), e.arg(2)); let b = e.read(s, n as usize).unwrap_or_default(); e.write(d, &b); r(d) },
        "memset" => |e: &mut Emu| { let (d, c, n) = (e.arg(0), e.arg(1) as u8, e.arg(2)); e.write(d, &vec![c; n as usize]); r(d) },
        "RtlFillMemory" => |e: &mut Emu| { let (d, n, c) = (e.arg(0), e.arg(1), e.arg(2) as u8); e.write(d, &vec![c; n as usize]); r(0) },
        "RtlZeroMemory" => |e: &mut Emu| { let (d, n) = (e.arg(0), e.arg(1)); e.write(d, &vec![0; n as usize]); r(0) },
        "RtlSecureZeroMemory" => |e: &mut Emu| { let (d, n) = (e.arg(0), e.arg(1)); e.write(d, &vec![0; n as usize]); r(d) },
        "memcmp" => |e: &mut Emu| { let (a, b, n) = (e.arg(0), e.arg(1), e.arg(2)); let (x, y) = (e.read(a, n as usize).unwrap_or_default(), e.read(b, n as usize).unwrap_or_default()); r(match x.cmp(&y) { std::cmp::Ordering::Less => u64::MAX, std::cmp::Ordering::Equal => 0, _ => 1 }) },
        "RtlCompareMemory" => |e: &mut Emu| { let (a, b, n) = (e.arg(0), e.arg(1), e.arg(2)); let (x, y) = (e.read(a, n as usize).unwrap_or_default(), e.read(b, n as usize).unwrap_or_default()); r(x.iter().zip(&y).take_while(|(p, q)| p == q).count() as u64) },
        "strlen" => |e: &mut Emu| { let s = e.s(0, false); r(s.len() as u64) }, "wcslen" => |e: &mut Emu| { let s = e.s(0, true); r(s.encode_utf16().count() as u64) },
        "strnlen" => |e: &mut Emu| { let (s, n) = (e.s(0, false), e.arg(1)); r((s.len() as u64).min(n)) }, "wcsnlen" => |e: &mut Emu| { let (s, n) = (e.s(0, true), e.arg(1)); r((s.encode_utf16().count() as u64).min(n)) },
        "strcpy" => |e: &mut Emu| { let (d, s) = (e.arg(0), e.s(1, false)); e.put_cstr(d, &s); r(d) }, "wcscpy" => |e: &mut Emu| { let (d, s) = (e.arg(0), e.s(1, true)); e.put_wstr(d, &s); r(d) },
        "strcat" => |e: &mut Emu| { let d = e.arg(0); let s = e.s(0, false) + &e.s(1, false); e.put_cstr(d, &s); r(d) }, "wcscat" => |e: &mut Emu| { let d = e.arg(0); let s = e.s(0, true) + &e.s(1, true); e.put_wstr(d, &s); r(d) },
        "strncpy" => |e: &mut Emu| { let (d, n) = (e.arg(0), e.arg(2)); let s: String = e.s(1, false).chars().take(n as usize).collect(); let mut b: Vec<u8> = s.bytes().collect(); b.resize(n as usize, 0); e.write(d, &b); r(d) },
        "wcsncpy" => |e: &mut Emu| { let (d, n) = (e.arg(0), e.arg(2)); let s: Vec<u16> = e.s(1, true).encode_utf16().take(n as usize).collect(); let mut b: Vec<u8> = s.iter().flat_map(|x| x.to_le_bytes()).collect(); b.resize(n as usize * 2, 0); e.write(d, &b); r(d) },
        "strcmp" => |e: &mut Emu| { let (a, b) = (e.s(0, false), e.s(1, false)); r(cmp(&a, &b)) }, "wcscmp" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); r(cmp(&a, &b)) },
        "_stricmp" => |e: &mut Emu| { let (a, b) = (e.s(0, false), e.s(1, false)); r(cmp(&a.to_lowercase(), &b.to_lowercase())) },
        "_wcsicmp" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); r(cmp(&a.to_lowercase(), &b.to_lowercase())) },
        "strncmp" => |e: &mut Emu| { let n = e.arg(2) as usize; let (a, b): (String, String) = (e.s(0, false).chars().take(n).collect(), e.s(1, false).chars().take(n).collect()); r(cmp(&a, &b)) },
        "wcsncmp" => |e: &mut Emu| { let n = e.arg(2) as usize; let (a, b): (String, String) = (e.s(0, true).chars().take(n).collect(), e.s(1, true).chars().take(n).collect()); r(cmp(&a, &b)) },
        "_strnicmp" => |e: &mut Emu| { let n = e.arg(2) as usize; let (a, b): (String, String) = (e.s(0, false).to_lowercase().chars().take(n).collect(), e.s(1, false).to_lowercase().chars().take(n).collect()); r(cmp(&a, &b)) },
        "_wcsnicmp" => |e: &mut Emu| { let n = e.arg(2) as usize; let (a, b): (String, String) = (e.s(0, true).to_lowercase().chars().take(n).collect(), e.s(1, true).to_lowercase().chars().take(n).collect()); r(cmp(&a, &b)) },
        "strchr" => |e: &mut Emu| { let (a, c) = (e.arg(0), e.arg(1) as u8 as char); let s = e.cstr(a); r(s.find(c).map_or(0, |i| a + i as u64)) },
        "strrchr" => |e: &mut Emu| { let (a, c) = (e.arg(0), e.arg(1) as u8 as char); let s = e.cstr(a); r(s.rfind(c).map_or(0, |i| a + i as u64)) },
        "wcschr" => |e: &mut Emu| { let (a, c) = (e.arg(0), e.arg(1) as u16); let s: Vec<u16> = e.wstr(a).encode_utf16().collect(); r(s.iter().position(|&x| x == c).map_or(0, |i| a + 2 * i as u64)) },
        "wcsrchr" => |e: &mut Emu| { let (a, c) = (e.arg(0), e.arg(1) as u16); let s: Vec<u16> = e.wstr(a).encode_utf16().collect(); r(s.iter().rposition(|&x| x == c).map_or(0, |i| a + 2 * i as u64)) },
        "strstr" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.s(1, false)); let s = e.cstr(a); r(s.find(&b).map_or(0, |i| a + i as u64)) },
        "wcsstr" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.s(1, true)); let s = e.wstr(a); r(s.find(&b).map_or(0, |i| a + 2 * s[..i].encode_utf16().count() as u64)) },
        "sprintf" => |e: &mut Emu| { let (d, fm) = (e.arg(0), e.s(1, false)); let s = format(e, &fm, false, va_from(2)); e.put_cstr(d, &s); r(s.len() as u64) },
        "swprintf" => |e: &mut Emu| { let (d, fm) = (e.arg(0), e.s(1, true)); let s = format(e, &fm, true, va_from(2)); e.put_wstr(d, &s); r(s.encode_utf16().count() as u64) },
        "_snprintf" => |e: &mut Emu| { let (d, n, fm) = (e.arg(0), e.arg(1), e.s(2, false)); let s = format(e, &fm, false, va_from(3)); let s: String = s.chars().take(n as usize).collect(); e.put_cstr(d, &s); r(s.len() as u64) },
        "_snwprintf" => |e: &mut Emu| { let (d, n, fm) = (e.arg(0), e.arg(1), e.s(2, true)); let s = format(e, &fm, true, va_from(3)); let s: String = s.chars().take(n as usize).collect(); e.put_wstr(d, &s); r(s.encode_utf16().count() as u64) },
        "_vsnprintf" => |e: &mut Emu| { let (d, n, fm, va) = (e.arg(0), e.arg(1), e.s(2, false), e.arg(3)); let s = format(e, &fm, false, va_list(va)); let s: String = s.chars().take(n as usize).collect(); e.put_cstr(d, &s); r(s.len() as u64) },
        "_vsnwprintf" => |e: &mut Emu| { let (d, n, fm, va) = (e.arg(0), e.arg(1), e.s(2, true), e.arg(3)); let s = format(e, &fm, true, va_list(va)); let s: String = s.chars().take(n as usize).collect(); e.put_wstr(d, &s); r(s.encode_utf16().count() as u64) },
        "vsprintf" => |e: &mut Emu| { let (d, fm, va) = (e.arg(0), e.s(1, false), e.arg(2)); let s = format(e, &fm, false, va_list(va)); e.put_cstr(d, &s); r(s.len() as u64) },
        "atoi" => |e: &mut Emu| { let s = e.s(0, false); r(atoi(&s) as u64) }, "atol" => |e: &mut Emu| { let s = e.s(0, false); r(atoi(&s) as u64) }, "_wtoi" => |e: &mut Emu| { let s = e.s(0, true); r(atoi(&s) as u64) },
        "strtol" => |e: &mut Emu| { let (s, base) = (e.s(0, false), e.arg(2) as u32); r(strtol(&s, base) as u64) }, "strtoul" => |e: &mut Emu| { let (s, base) = (e.s(0, false), e.arg(2) as u32); r(strtol(&s, base) as u64) },
        "wcstol" => |e: &mut Emu| { let (s, base) = (e.s(0, true), e.arg(2) as u32); r(strtol(&s, base) as u64) }, "wcstoul" => |e: &mut Emu| { let (s, base) = (e.s(0, true), e.arg(2) as u32); r(strtol(&s, base) as u64) },
        "tolower" => |e: &mut Emu| r((e.arg(0) as u8).to_ascii_lowercase() as u64), "toupper" => |e: &mut Emu| r((e.arg(0) as u8).to_ascii_uppercase() as u64),
        "towlower" => |e: &mut Emu| r(char::from_u32(e.arg(0) as u32 & 0xffff).map_or(0, |c| c.to_lowercase().next().unwrap() as u64)),
        "towupper" => |e: &mut Emu| r(char::from_u32(e.arg(0) as u32 & 0xffff).map_or(0, |c| c.to_uppercase().next().unwrap() as u64)),
        "isdigit" => |e: &mut Emu| r((e.arg(0) as u8).is_ascii_digit() as u64), "isalpha" => |e: &mut Emu| r((e.arg(0) as u8).is_ascii_alphabetic() as u64),
        "isspace" => |e: &mut Emu| r((e.arg(0) as u8).is_ascii_whitespace() as u64), "isxdigit" => |e: &mut Emu| r((e.arg(0) as u8).is_ascii_hexdigit() as u64),
        "abs" => |e: &mut Emu| r((e.arg(0) as i32).unsigned_abs() as u64), "labs" => |e: &mut Emu| r((e.arg(0) as i32).unsigned_abs() as u64),
        "__chkstk" => |e: &mut Emu| r(e.g(RAX)), "_chkstk" => |e: &mut Emu| r(e.g(RAX)),
        "RtlComputeCrc32" => |e: &mut Emu| { let (init, b, n) = (e.arg(0) as u32, e.arg(1), e.arg(2)); let d = e.read(b, n as usize).unwrap_or_default(); let mut c = !init; for x in d { c ^= x as u32; for _ in 0..8 { c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 }; } } r(!c as u64) },
        "RtlRandom" => |e: &mut Emu| { let p = e.arg(0); let v = e.r32(p).wrapping_mul(0x7fff_ffed).wrapping_add(0x7fff_ffc3) & 0x7fff_ffff; e.w32(p, v); r(v as u64) },
        "RtlRandomEx" => |e: &mut Emu| { let p = e.arg(0); let v = e.r32(p).wrapping_mul(0x7fff_ffed).wrapping_add(0x7fff_ffc3) & 0x7fff_ffff; e.w32(p, v); r(v as u64) },
        "RtlUniform" => |e: &mut Emu| { let p = e.arg(0); let v = e.r32(p).wrapping_mul(0x7fff_ffed).wrapping_add(0x7fff_ffc3) & 0x7fff_ffff; e.w32(p, v); r(v as u64) },
        "RtlGetCurrentDirectory_U" => |e: &mut Emu| { let (n, b) = (e.arg(0), e.arg(1)); e.put_s(b, n / 2, "C:\\Users\\Admin\\Desktop", true); r(46) },
        "RtlDosPathNameToNtPathName_U" => |e: &mut Emu| { let (s, us) = (e.s(0, true), e.arg(1)); e.set_ustr(us, &format!("\\??\\{s}")); t() },
        "RtlDosPathNameToNtPathName_U_WithStatus" => |e: &mut Emu| { let (s, us) = (e.s(0, true), e.arg(1)); e.set_ustr(us, &format!("\\??\\{s}")); r(0) },
    );
}

fn cmp(a: &str, b: &str) -> u64 { match a.cmp(b) { std::cmp::Ordering::Less => u64::MAX, std::cmp::Ordering::Equal => 0, _ => 1 } }
pub fn atoi_pub(s: &str) -> i64 { atoi(s) }
fn atoi(s: &str) -> i64 { let s = s.trim_start(); let (neg, d) = match s.strip_prefix('-') { Some(x) => (true, x), None => (false, s.trim_start_matches('+')) }; let v: i64 = d.chars().take_while(|c| c.is_ascii_digit()).fold(0, |a, c| a.wrapping_mul(10) + (c as i64 - 48)); if neg { -v } else { v } }
fn strtol(s: &str, base: u32) -> i64 {
    let s = s.trim_start();
    let (neg, s) = match s.strip_prefix('-') { Some(x) => (true, x), None => (false, s.trim_start_matches('+')) };
    let (base, s) = if (base == 16 || base == 0) && (s.starts_with("0x") || s.starts_with("0X")) { (16, &s[2..]) } else if base == 0 && s.starts_with('0') && s.len() > 1 { (8, &s[1..]) } else { (if base == 0 { 10 } else { base }, s) };
    let v = s.chars().map_while(|c| c.to_digit(base)).fold(0i64, |a, d| a.wrapping_mul(base as i64) + d as i64);
    if neg { -v } else { v }
}

fn open_req(e: &mut Emu, c: u64, verb: &str, path: &str, secure: bool) -> R {
    let hp = net_info(e, c);
    let verb = if verb.is_empty() { "GET" } else { verb };
    let (host, port) = hp.rsplit_once(':').map_or((hp.clone(), 0), |(h, p)| (h.to_string(), p.parse().unwrap_or(0)));
    let scheme = if secure || port == 443 { "https" } else { "http" };
    let portpart = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) || port == 0 { String::new() } else { format!(":{port}") };
    let path = if path.is_empty() { "/".to_string() } else if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    let url = format!("{scheme}://{host}{portpart}{path}");
    e.ioc("url", url.clone());
    r(net_handle(e, "request", format!("{verb} {url}")))
}
fn open_url(e: &mut Emu, u: &str, hd: &str) -> R {
    e.ioc("url", u.to_string());
    let (_, host, _, _, _) = crack(u);
    resolve_note(e, &host);
    if !hd.trim().is_empty() { e.logln(&format!("  [headers {}]", hd.trim().replace("\r\n", " | "))); }
    r(net_handle(e, "request", format!("GET {u}")))
}
fn query_info(e: &mut Emu, w: bool) -> R {
    let (lv, b, pl) = (e.arg(1) as u32, e.arg(2), e.arg(3));
    match lv & 0xffff {
        19 => { if lv & 0x2000_0000 != 0 { e.w32(b, 200); e.w32(pl, 4); } else { let cap = e.r32(pl) as u64 / if w { 2 } else { 1 }; e.put_s(b, cap, "200", w); e.w32(pl, if w { 6 } else { 3 }); } t() }
        5 => { if lv & 0x2000_0000 != 0 { e.w32(b, 0); e.w32(pl, 4); t() } else { e.set_last_error(12150); f() } }
        _ => { e.set_last_error(12150); f() }
    }
}
fn download(e: &mut Emu, u: &str, p: &str) -> R {
    e.ioc("url", u.to_string());
    e.ioc("file", format!("{p} (download of {u})"));
    let (_, host, _, _, _) = crack(u);
    resolve_note(e, &host);
    r(0x800C_0005)
}
