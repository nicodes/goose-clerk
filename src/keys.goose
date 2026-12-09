// RSA public keys for verifying session tokens: a JWK, a JWKS, or a PEM.
namespace clerk;
import std;
import json;
import base64;

/// The smallest and largest RSA modulus accepted, in bits.
let MIN_KEY_BITS: i64 = 2048;
/// See `MIN_KEY_BITS`.
let MAX_KEY_BITS: i64 = 4096;

/// An RSA public key as the DER RSAPublicKey that goose-tls verifies with, and its key id when one is known.
struct Key {
    der: u8[..600] = [],
    kid: u8[..64]  = [],
    ok:  bool      = false,
}

// DER length bytes for a content length below 65536.
fn der_header(out: u8[>..]&, tag: u8, len: i64) {
    out.push(tag);
    if len < 128 { out.push(len as! u8); }
    else if len < 256 { out.push(0x81); out.push(len as! u8); }
    else { out.push(0x82); out.push((len >> 8) as! u8); out.push((len & 255) as! u8); }
}

fn der_integer(out: u8[>..]&, magnitude: const u8[:]) {
    let lead = (magnitude[0] & 0x80) != 0;
    der_header(out, 0x02, magnitude.len + (if lead { 1 } else { 0 }));
    if lead { out.push(0); }
    out.append(magnitude);
}

// Strips leading zero bytes of a big-endian number.
fn trim_zeros(b: const u8[:]) -> const u8[:] {
    var i = 0;
    while i < b.len - 1 && b[i] == 0 { i++; }
    return b[i..b.len];
}

/// Builds a key from big-endian modulus and exponent bytes. False when the modulus is outside 2048 to 4096 bits or the
/// exponent is even or below 3 (or above 32 bits).
fn key_from_parts(n_raw: const u8[:], e_raw: const u8[:], out: Key&) -> bool {
    out.ok = false;
    if n_raw.len == 0 || e_raw.len == 0 || e_raw.len > 8 { return false; }
    let n = trim_zeros(n_raw);
    let e = trim_zeros(e_raw);
    var bits = n.len * 8;
    var top = n[0];
    while (top & 0x80) == 0 { top = top << 1; bits--; }
    if bits < MIN_KEY_BITS || bits > MAX_KEY_BITS { return false; }
    if e.len > 4 || (e[e.len - 1] & 1) == 0 || (e.len == 1 && e[0] < 3) { return false; }
    var body: u8[>..] = [];
    der_integer(body, n);
    der_integer(body, e);
    var seq: u8[>..] = [];
    der_header(seq, 0x30, body.len);
    seq.append(body[..]);
    if seq.len > 600 { return false; }
    out.der.clear();
    out.der.append(seq[..]);
    out.ok = true;
    return true;
}

fn jwk_object(obj: json::Node?, out: Key&) -> bool {
    let kty, a = json::as_string(json::member(obj, "kty"));
    if !a || kty != "RSA" { return false; }
    // A key that says it is for something other than signatures, or for another algorithm, is refused.
    let use, hasuse = json::as_string(json::member(obj, "use"));
    if hasuse && use != "sig" { return false; }
    let alg, hasalg = json::as_string(json::member(obj, "alg"));
    if hasalg && alg != "RS256" { return false; }
    let ns, b = json::as_string(json::member(obj, "n"));
    let es, c = json::as_string(json::member(obj, "e"));
    if !b || !c { return false; }
    var n: u8[>..] = [];
    var e: u8[>..] = [];
    if !base64url_decode(n, ns) || !base64url_decode(e, es) { return false; }
    if !key_from_parts(n[..], e[..], out) { return false; }
    let kid, hk = json::as_string(json::member(obj, "kid"));
    out.kid.clear();
    if hk && kid.len <= 64 { out.kid.append(kid); }
    return true;
}

/// Reads a JWK (`{"kty":"RSA","n":...,"e":...}`) or a JWKS (`{"keys":[...]}`, the first RSA signing key is taken).
fn key_from_jwk(text: const u8[:], out: Key&) -> bool {
    out.ok = false;
    if text.len == 0 || text.len > 4096 { return false; }
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, error = json::parse(text, doc, decoded);
    guard root else { return false; }
    let keys = json::member(root, "keys");
    if keys {
        var found = false;
        fn each(n: json::Node&) {
            if !found && jwk_object(n, out) { found = true; }
        }
        json::each(keys, each);
        return found;
    }
    return jwk_object(root, out);
}

// The DER RSAPublicKey inside a SubjectPublicKeyInfo of rsaEncryption, or empty.
fn spki_to_rsa_public_key(spki: const u8[:]) -> const u8[:] {
    var r = der::reader(spki);
    let none = spki[0..0];
    let outer = der::expect(r, der::SEQUENCE);
    if !r.ok || !der::empty(r) { return none; }
    var ir = der::reader(outer.content);
    let alg = der::expect(ir, der::SEQUENCE);
    let bits = der::expect(ir, der::BIT_STRING);
    if !ir.ok || !der::empty(ir) || bits.content.len < 2 || bits.content[0] != 0 { return none; }
    var ar = der::reader(alg.content);
    let oid = der::expect(ar, der::OID);
    if !ar.ok { return none; }
    // 1.2.840.113549.1.1.1 rsaEncryption
    let want: u8[9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    if oid.content != want[..] { return none; }
    return bits.content[1..bits.content.len];
}

/// Reads a PEM public key: `BEGIN PUBLIC KEY` (SubjectPublicKeyInfo) or `BEGIN RSA PUBLIC KEY` (PKCS#1). The two-character
/// text `\n` stands for a newline, so a key kept on one line in an environment variable works.
fn key_from_pem(text: const u8[:], out: Key&) -> bool {
    out.ok = false;
    if text.len == 0 || text.len > 4096 { return false; }
    var flat: u8[>..] = [];
    var i = 0;
    while i < text.len {
        if text[i] == '\\' && i + 1 < text.len && text[i + 1] == 'n' { flat.push('\n'); i += 2; }
        else { flat.push(text[i]); i++; }
    }
    // Find the armour lines.
    var body:  u8[>..] = [];
    var label: u8[>..] = [];
    var inside = false;
    var done = false;
    var p = 0;
    while p < flat.len {
        var q = p;
        while q < flat.len && flat[q] != '\n' { q++; }
        var line = flat[p..q];
        while line.len > 0 && (line[line.len - 1] == '\r' || line[line.len - 1] == ' ') { line = line[0..line.len - 1]; }
        p = q + 1;
        if line.len == 0 { continue; }
        if line.len > 11 && line[0..11] == "-----BEGIN " && line[line.len - 5..line.len] == "-----" {
            if inside || done { return false; }
            inside = true;
            label.append(line[11..line.len - 5]);
            continue;
        }
        if line.len > 9 && line[0..9] == "-----END " {
            if !inside { return false; }
            inside = false;
            done = true;
            if line[9..line.len - 5] != label[..] { return false; }
            continue;
        }
        if !inside { return false; }
        for c in line {
            let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
            if !ok { return false; }
            body.push(c);
        }
    }
    if !done || inside { return false; }
    var raw: u8[>..] = [];
    if !base64::decode(raw, body[..]) { return false; }
    var rsa_key: const u8[:] = raw[..];
    if label[..] == "PUBLIC KEY" { rsa_key = spki_to_rsa_public_key(raw[..]); }
    else if label[..] != "RSA PUBLIC KEY" { return false; }
    if rsa_key.len == 0 { return false; }
    var r = der::reader(rsa_key);
    let seq = der::expect(r, der::SEQUENCE);
    if !r.ok || !der::empty(r) { return false; }
    var kr = der::reader(seq.content);
    let nt = der::expect(kr, der::INTEGER);
    let et = der::expect(kr, der::INTEGER);
    if !kr.ok || !der::empty(kr) { return false; }
    let n = der::unsigned_integer(nt, kr);
    let e = der::unsigned_integer(et, kr);
    if !kr.ok { return false; }
    out.kid.clear();
    return key_from_parts(n, e, out);
}

/// Reads a key in either form: text starting with `{` is a JWK or JWKS, anything else a PEM.
fn key_from_text(text: const u8[:], out: Key&) -> bool {
    var i = 0;
    while i < text.len && (text[i] == ' ' || text[i] == '\n' || text[i] == '\r' || text[i] == '\t') { i++; }
    if i < text.len && text[i] == '{' { return key_from_jwk(text, out); }
    return key_from_pem(text, out);
}
