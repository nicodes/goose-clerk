// The client configuration, derived from a publishable key.
namespace clerk;
import std;
import base64;

/// Where a Clerk instance answers.
struct Config {
    /// The Frontend API origin, for example `https://clerk.example.com`. This is also the `iss` of the instance's session tokens.
    origin: u8[..270] = [],
    /// True for a `pk_live_` key, false for `pk_test_`.
    live: bool = false,
}

/// The longest host name accepted.
let MAX_HOST: i64 = 253;

fn host_char_ok(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

fn valid_host(h: const u8[:]) -> bool {
    if h.len < 3 || h.len > MAX_HOST || h[0] == '.' || h[h.len - 1] == '.' || h[0] == '-' { return false; }
    var dots = 0;
    for i in h.len {
        if !host_char_ok(h[i]) { return false; }
        if h[i] == '.' { dots++; if h[i - 1] == '.' { return false; } }
    }
    return dots > 0;
}

/// Reads a publishable key (`pk_live_...` or `pk_test_...`, the base64 of `<frontend-api-host>$`). False when the key is
/// malformed, so a secret key (`sk_...`) or a mistyped value is refused.
fn config_from_key(key: const u8[:], out: Config&) -> bool {
    var rest: const u8[:] = key;
    var live = false;
    if key.len > 8 && key[0..8] == "pk_live_" { live = true; rest = key[8..key.len]; }
    else if key.len > 8 && key[0..8] == "pk_test_" { rest = key[8..key.len]; }
    else { return false; }
    if rest.len > 400 { return false; }
    var padded: u8[>..] = [];
    for c in rest {
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
        if !ok { return false; }
        padded.push(c);
    }
    while padded.len % 4 != 0 { padded.push('='); }
    var host: u8[>..] = [];
    if !base64::decode(host, padded[..]) || host.len < 2 || host[host.len - 1] != '$' { return false; }
    let name = host[0..host.len - 1];
    if !valid_host(name) { return false; }
    out.origin.clear();
    out.origin.append("https://");
    out.origin.append(name);
    out.live = live;
    return true;
}

/// A configuration for an explicit origin: `https://host`, or `http://127.0.0.1:port` or `http://localhost:port` for a
/// local fixture server. False for anything else (no path, no query, no credentials, no other cleartext host).
fn config_with_origin(origin: const u8[:], out: Config&) -> bool {
    if origin.len < 9 || origin.len > 270 { return false; }
    var start = 0;
    if origin[0..8] == "https://" { start = 8; }
    else if origin.len > 7 && origin[0..7] == "http://" {
        let h = origin[7..origin.len];
        let local = (h.len >= 9 && h[0..9] == "127.0.0.1") || (h.len >= 9 && h[0..9] == "localhost");
        if !local { return false; }
        start = 7;
    } else { return false; }
    for i in origin.len - start {
        let c = origin[start + i];
        if !(host_char_ok(c) || c == ':' || (c >= '0' && c <= '9')) { return false; }
    }
    out.origin.clear();
    out.origin.append(origin);
    out.live = false;
    return true;
}
