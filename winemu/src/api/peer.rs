//! Fake remote peer for emulated TCP sockets. Plaintext HTTP is answered directly; TLS is terminated
//! here (MITM) with a per-host certificate signed by winemu's own CA, which is injected into the CA
//! bundles the sample reads. Decrypted requests become C2 IOCs. Nothing leaves the host.
use crate::emu::Emu;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{Read, Write};
use std::sync::{Arc, OnceLock};

struct Ca { cert: rcgen::Certificate, key: rcgen::KeyPair }
fn ca() -> &'static Ca {
    static CA: OnceLock<Ca> = OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().expect("ca key");
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
        p.distinguished_name.push(rcgen::DnType::CommonName, "Global Root Services CA");
        p.distinguished_name.push(rcgen::DnType::OrganizationName, "Global Root Services");
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign, rcgen::KeyUsagePurpose::DigitalSignature];
        let cert = p.self_signed(&key).expect("ca cert");
        Ca { cert, key }
    })
}
/// PEM of the CA the emulated system trusts.
pub fn ca_pem() -> String { ca().cert.pem() }
pub fn ca_der() -> Vec<u8> { ca().cert.der().to_vec() }

fn server_config(host: &str) -> Option<Arc<rustls::ServerConfig>> {
    let ca = ca();
    let key = rcgen::KeyPair::generate().ok()?;
    let mut p = rcgen::CertificateParams::new(vec![host.to_string()]).ok()?;
    p.distinguished_name.push(rcgen::DnType::CommonName, host);
    let leaf = p.signed_by(&key, &ca.cert, &ca.key).ok()?;
    let chain = vec![CertificateDer::from(leaf.der().to_vec()), CertificateDer::from(ca.cert.der().to_vec())];
    let pk = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().ok()?.with_no_client_auth().with_single_cert(chain, pk).ok()?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Some(Arc::new(cfg))
}

pub struct Peer {
    host: String,
    tls: Option<Box<rustls::ServerConnection>>,
    started: bool,
    /// "100 Continue" already sent for the request being received.
    cont: bool,
    req: Vec<u8>,
    out: Vec<u8>,
}

/// Host name for a socket's peer string, e.g. "34.117.0.11:443 (httpbin.org)" -> "httpbin.org".
fn peer_host(peer: &str) -> String {
    if let Some(i) = peer.find('(') { return peer[i + 1..].trim_end_matches(')').to_string(); }
    peer.rsplit_once(':').map_or(peer, |(h, _)| h).to_string()
}

/// Bytes the sample sent on socket `s` (connected to `peer`).
pub fn on_send(e: &mut Emu, s: u64, peer: &str, d: &[u8]) {
    let mut p = e.peers.remove(&s).unwrap_or_else(|| Peer { host: peer_host(peer), tls: None, started: false, cont: false, req: vec![], out: vec![] });
    if !p.started {
        p.started = true;
        if d.len() > 5 && d[0] == 0x16 && d[1] == 3 {
            if let Some(sni) = super::net::tls_sni(d) { p.host = sni; }
            match server_config(&p.host).and_then(|c| rustls::ServerConnection::new(c).ok()) {
                Some(c) => { p.tls = Some(Box::new(c)); e.logln(&format!("  [TLS intercept for {}]", p.host)); }
                None => e.logln(&format!("  [TLS intercept setup failed for {}]", p.host)),
            }
        }
    }
    if let Some(c) = p.tls.as_mut() {
        let mut rd = d;
        while !rd.is_empty() {
            if c.read_tls(&mut rd).map_or(true, |n| n == 0) { break; }
            if let Err(err) = c.process_new_packets() {
                e.note(format!("TLS to {} failed: {err} (client rejected the intercept certificate?)", p.host));
                let _ = c.write_tls(&mut p.out);
                e.peers.insert(s, p);
                return;
            }
        }
        let mut buf = vec![];
        let _ = c.reader().read_to_end(&mut buf); // WouldBlock once drained
        p.req.extend(buf);
    } else {
        p.req.extend_from_slice(d);
    }
    // Headers in, body still to come, client sent `Expect: 100-continue`: tell it to go on (as
    // servers do), or it waits for a response that never comes.
    if !p.cont && http_len(&p.req).is_none() {
        if let Some(h) = p.req.windows(4).position(|w| w == b"\r\n\r\n") {
            if String::from_utf8_lossy(&p.req[..h]).to_lowercase().contains("expect: 100-continue") {
                p.cont = true;
                let c100 = b"HTTP/1.1 100 Continue\r\n\r\n";
                match p.tls.as_mut() { Some(c) => { let _ = c.writer().write_all(c100); } None => p.out.extend_from_slice(c100) }
            }
        }
    }
    while let Some(n) = http_len(&p.req) {
        p.cont = false;
        let req: Vec<u8> = p.req.drain(..n).collect();
        let resp = handle_http(e, &p.host, p.tls.is_some(), &req);
        match p.tls.as_mut() { Some(c) => { let _ = c.writer().write_all(&resp); } None => p.out.extend(resp) }
    }
    if let Some(c) = p.tls.as_mut() { while c.wants_write() { if c.write_tls(&mut p.out).is_err() { break; } } }
    e.peers.insert(s, p);
}

/// Up to `n` bytes the peer has for the sample; empty means the peer closed the connection.
pub fn on_recv(e: &mut Emu, s: u64, n: usize) -> Vec<u8> {
    let Some(p) = e.peers.get_mut(&s) else { return vec![] };
    let k = n.min(p.out.len());
    p.out.drain(..k).collect()
}
pub fn pending(e: &Emu, s: u64) -> usize { e.peers.get(&s).map_or(0, |p| p.out.len()) }

/// Length of the first complete HTTP request in `b`, if any.
fn http_len(b: &[u8]) -> Option<usize> {
    let h = b.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&b[..h]).to_lowercase();
    if !["get ", "post ", "put ", "head ", "delete ", "patch ", "options "].iter().any(|m| head.starts_with(m)) { return None; }
    let cl = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
    if head.contains("transfer-encoding: chunked") {
        let end = b[h..].windows(5).position(|w| w == b"0\r\n\r\n")?;
        return Some(h + end + 5);
    }
    (b.len() >= h + cl).then_some(h + cl)
}

// shortcut: one generic JSON body for every request; make per-URL responses configurable when a sample needs a specific reply.
// Superset of the common geo-IP schemas (ip-api, ipinfo, ipapi.co, ipwho.is); every VPN/proxy/hosting flag is false
// because stealers quit on those.
const BODY: &str = r#"{"status":"success","success":true,"ok":true,"message":"ok",
"origin":"73.162.84.17","ip":"73.162.84.17","query":"73.162.84.17","hostname":"host-73-162-84-17.example.net",
"country":"US","country_name":"United States","countryCode":"US","country_code":"US","region":"Virginia","regionName":"Virginia","region_code":"VA",
"city":"Ashburn","zip":"20147","postal":"20147","lat":39.04,"lon":-77.49,"latitude":39.04,"longitude":-77.49,"loc":"39.0400,-77.4900",
"timezone":"America/New_York","isp":"Example ISP","org":"AS64500 Example ISP","as":"AS64500 Example ISP","asname":"EXAMPLE-ISP",
"mobile":false,"proxy":false,"hosting":false,
"asn":{"asn":"AS64500","name":"Example ISP","domain":"example.net","route":"73.162.0.0/16","type":"isp"},
"company":{"name":"Example ISP","domain":"example.net","type":"isp"},
"privacy":{"vpn":false,"proxy":false,"tor":false,"relay":false,"hosting":false,"service":""},
"abuse":{"address":"","country":"US","email":"abuse@example.net","name":"Example ISP","network":"73.162.0.0/16","phone":""},
"domains":{"ip":"73.162.84.17","total":0,"domains":[]}}"#;

fn handle_http(e: &mut Emu, host: &str, tls: bool, req: &[u8]) -> Vec<u8> {
    let h = req.windows(4).position(|w| w == b"\r\n\r\n").map_or(req.len(), |i| i + 4);
    let head = String::from_utf8_lossy(&req[..h]).into_owned();
    let line = head.lines().next().unwrap_or("").to_string();
    let mut it = line.split_whitespace();
    let (method, path) = (it.next().unwrap_or("GET").to_string(), it.next().unwrap_or("/").to_string());
    let hosthdr = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.trim().to_string())).unwrap_or(host.to_string());
    let url = if path.starts_with("http") { path.clone() } else { format!("{}://{hosthdr}{path}", if tls { "https" } else { "http" }) };
    let headers: Vec<&str> = head.lines().skip(1).filter(|l| !l.is_empty()).collect();
    e.ioc("url", url.clone());
    e.iocs.last_net_host = hosthdr.split(':').next().unwrap_or("").to_string();
    e.ioc("host", hosthdr.split(':').next().unwrap_or("").to_string());
    if let Some(ua) = headers.iter().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.trim().to_string())) { e.ioc("ua", ua); }
    let body = &req[h..];
    let preview: String = String::from_utf8_lossy(&body[..body.len().min(600)]).chars().map(|c| if c.is_control() { '.' } else { c }).collect();
    e.ioc("http", format!("{method} {url} headers: {}{}", headers.join(" | "), if body.is_empty() { String::new() } else { format!(" body({}): {preview}", body.len()) }));
    super::net::sent_pub(e, if tls { "https_request" } else { "http_request" }, req);
    let echo_host = ECHO_HOSTS.get().is_some_and(|v| v.iter().any(|h| hosthdr.to_lowercase().contains(h.as_str())));
    let (status, ctype, body) = match (canned(&hosthdr, &path), BODY_OVERRIDE.get().filter(|_| !echo_host)) {
        (Some((s, c, b)), _) => (s, c, b.into_bytes()),
        (None, Some(b)) => ("200 OK", "application/octet-stream", b.clone()),
        (None, None) => ("200 OK", "application/json", echo_body(&url, &headers, body).into_bytes()),
    };
    let mut resp = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len()).into_bytes();
    resp.extend(body);
    resp
}

/// The fake victim's public IP: residential-looking, since stealers and loaders check "hosting"/private ranges.
const PUBLIC_IP: &str = "73.162.84.17";
/// Well-known connectivity checks answer what the real service answers (Windows NCSI, captive-portal
/// probes, plain-text "what is my IP" services); everything else gets the generic echo JSON.
fn canned(host: &str, path: &str) -> Option<(&'static str, &'static str, String)> {
    let h = host.split(':').next().unwrap_or("").to_lowercase();
    let p = path.split('?').next().unwrap_or("/").to_lowercase();
    let q = path.split_once('?').map_or("", |(_, q)| q);
    let txt = |s: String| Some(("200 OK", "text/plain", s));
    let on = |d: &str| h == d || h.ends_with(&format!(".{d}"));
    if on("msftconnecttest.com") && p.ends_with("/connecttest.txt") { return txt("Microsoft Connect Test".into()); }
    if on("msftncsi.com") && p.ends_with("/ncsi.txt") { return txt("Microsoft NCSI".into()); }
    if p.ends_with("/generate_204") || p.ends_with("/gen_204") { return Some(("204 No Content", "text/plain", String::new())); }
    if on("captive.apple.com") || p.ends_with("/hotspot-detect.html") {
        return Some(("200 OK", "text/html", "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>".into()));
    }
    if on("checkip.dyndns.org") || on("checkip.dyndns.com") {
        return Some(("200 OK", "text/html", format!("<html><head><title>Current IP Check</title></head><body>Current IP Address: {PUBLIC_IP}</body></html>")));
    }
    let plain = ["icanhazip.com", "checkip.amazonaws.com", "ident.me", "ifconfig.co", "wtfismyip.com", "ipecho.net", "myexternalip.com", "ip.seeip.org", "ipv4bot.whatismyipaddress.com"];
    let ipify = (on("ipify.org") || on("ifconfig.me")) && !q.contains("json") && !p.contains("json");
    if ipify || plain.iter().any(|d| on(d)) && !p.contains("json") || on("ipinfo.io") && p == "/ip" {
        return txt(format!("{PUBLIC_IP}\n"));
    }
    None
}
#[test]
fn canned_checks() {
    assert_eq!(canned("www.msftconnecttest.com", "/connecttest.txt").unwrap().2, "Microsoft Connect Test");
    assert_eq!(canned("api.ipify.org", "/").unwrap().2, "73.162.84.17\n");
    assert!(canned("api.ipify.org", "/?format=json").is_none());
    assert!(canned("ipinfo.io", "/widget").is_none());
    assert_eq!(canned("clients3.google.com", "/generate_204").unwrap().0, "204 No Content");
}

/// `--http-body FILE`: every fake HTTP(S) reply carries this body instead of the echo JSON.
pub static BODY_OVERRIDE: OnceLock<Vec<u8>> = OnceLock::new();
/// `--http-echo-hosts a,b`: hosts (substring match) that keep the echo JSON reply even with `--http-body`.
pub static ECHO_HOSTS: OnceLock<Vec<String>> = OnceLock::new();

/// Generic JSON reply plus an httpbin/postman-echo style echo of the request, which is what
/// connectivity checks usually validate.
fn echo_body(url: &str, headers: &[&str], body: &[u8]) -> String {
    let mut v: serde_json::Map<String, serde_json::Value> = serde_json::from_str(BODY).unwrap_or_default();
    let query = url.split_once('?').map_or("", |(_, q)| q);
    let args: serde_json::Map<String, serde_json::Value> = query.split('&').filter(|s| !s.is_empty())
        .map(|kv| { let (k, x) = kv.split_once('=').unwrap_or((kv, "")); (k.to_string(), x.into()) }).collect();
    let hdrs: serde_json::Map<String, serde_json::Value> = headers.iter().filter_map(|l| l.split_once(':')).map(|(k, x)| (k.trim().to_string(), x.trim().into())).collect();
    let text = String::from_utf8_lossy(body).into_owned();
    v.insert("args".into(), args.into());
    v.insert("headers".into(), hdrs.into());
    v.insert("url".into(), url.into());
    v.insert("data".into(), text.clone().into());
    v.insert("json".into(), serde_json::from_str(&text).unwrap_or(serde_json::Value::Null));
    v.insert("form".into(), serde_json::Value::Object(Default::default()));
    serde_json::Value::Object(v).to_string()
}

#[test]
fn echo() {
    let b = echo_body("https://httpbin.org/get?1=2", &["Host: httpbin.org"], b"");
    let v: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["args"]["1"], "2");
    assert_eq!(v["headers"]["Host"], "httpbin.org");
    assert_eq!(http_len(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), Some(27));
    assert_eq!(http_len(b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nab"), None);
}
