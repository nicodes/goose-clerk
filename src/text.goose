// Small text helpers shared by the client and the verifier.
namespace clerk;
import std;
import base64;

/// Appends `s` to `out` percent-encoded for an application/x-www-form-urlencoded value.
fn form_escape(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        let plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
        if plain { out.push(c); }
        else {
            out.push('%');
            out.push("0123456789ABCDEF"[(c >> 4) as i64]);
            out.push("0123456789ABCDEF"[(c & 15) as i64]);
        }
    }
}

/// True when every byte is printable ASCII (no spaces, no controls, no DEL).
fn is_token_text(s: const u8[:]) -> bool {
    for c in s { if c <= 32 || c >= 127 { return false; } }
    return true;
}

fn lower(c: u8) -> u8 { return if c >= 'A' && c <= 'Z' { c + 32 } else { c }; }

fn equals_ignore_case(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len { if lower(a[i]) != lower(b[i]) { return false; } }
    return true;
}

/// Decodes unpadded or padded base64url (RFC 4648 section 5) into `out`. False on any invalid byte or length.
fn base64url_decode(out: u8[>..]&, s: const u8[:]) -> bool {
    if s.len == 0 || s.len % 4 == 1 { return false; }
    var std64: u8[>..] = [];
    for c in s {
        if c == '=' { return false; }
        std64.push(if c == '-' { '+' } else if c == '_' { '/' } else { c });
    }
    while std64.len % 4 != 0 { std64.push('='); }
    return base64::decode(out, std64[..]);
}

/// Appends the unpadded base64url text of `src` to `out`.
fn base64url_encode(out: u8[>..]&, src: const u8[:]) {
    var std64: u8[>..] = [];
    base64::encode(std64, src);
    for c in std64[..] {
        if c == '=' { continue; }
        out.push(if c == '+' { '-' } else if c == '/' { '_' } else { c });
    }
}

/// The value of the last header named `name` in a block of "Name: value" lines (one or several HTTP responses, as
/// `curl --dump-header` writes them). Found is false when there is no such header.
fn header_value(headers: const u8[:], name: const u8[:], found: bool&) -> u8[>..] {
    var value: u8[>..] = [];
    found = false;
    var i = 0;
    while i < headers.len {
        var j = i;
        while j < headers.len && headers[j] != '\n' { j++; }
        var end = j;
        if end > i && headers[end - 1] == '\r' { end--; }
        var colon = i;
        while colon < end && headers[colon] != ':' { colon++; }
        if colon < end && equals_ignore_case(headers[i..colon], name) {
            var a = colon + 1;
            while a < end && (headers[a] == ' ' || headers[a] == '\t') { a++; }
            var b = end;
            while b > a && (headers[b - 1] == ' ' || headers[b - 1] == '\t') { b--; }
            value.clear();
            value.append(headers[a..b]);
            found = true;
        }
        i = j + 1;
    }
    return value;
}
