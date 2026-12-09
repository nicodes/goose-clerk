// Verifying a Clerk session token (a JWT signed with RS256).
namespace clerk;
import std;
import json;
import tls;

/// Why a token was refused.
enum Reason {
    Ok,
    /// The raw token is longer than `VerifyOptions.max_token_bytes`.
    TooLarge,
    /// Not three base64url parts, or a part that is not valid JSON.
    Malformed,
    /// The header's `alg` is not exactly `RS256`, or it carries `crit`, `jku`, `jwk` or `x5u`.
    BadAlgorithm,
    /// The token's `kid` is not the configured key's.
    WrongKey,
    BadSignature,
    /// `exp` is missing or not an integer.
    MissingExp,
    /// `sub` is missing, not a string, or empty.
    MissingSub,
    Expired,
    /// `nbf` or `iat` is in the future beyond the allowed skew.
    NotYetValid,
    /// `nbf` or `iat` is present but not an integer.
    BadTime,
    WrongIssuer,
    /// An allow-list of authorized parties is set and `azp` is absent or not in it.
    WrongParty,
    /// The configured key or options are unusable.
    BadConfig,
}

/// The default and the largest accepted raw token size.
let DEFAULT_MAX_TOKEN: i64 = 8192;
/// The largest clock skew accepted, in seconds, whatever the options say.
let MAX_LEEWAY: i64 = 300;

/// How to verify.
struct VerifyOptions {
    /// The exact `iss` to require: the Frontend API origin, with no trailing slash.
    issuer: u8[..270] = [],
    /// The key to verify with.
    key: Key = Key { .. },
    /// Clock skew allowed for `exp`, `nbf` and `iat`, in seconds (clamped to 0..300).
    leeway: i64 = 5,
    /// Raw token size limit in bytes (clamped to 16384).
    max_token_bytes: i64 = 8192,
    /// A comma-separated allow-list of `azp` values; empty means `azp` is not checked.
    authorized_parties: u8[..512] = [],
}

/// A verified token's claims. `payload` is the raw claims JSON, for `claim_string` and `claim_int`.
struct Verified {
    reason:  Reason     = Reason.BadConfig,
    sub:     u8[..128]  = [],
    sid:     u8[..128]  = [],
    iss:     u8[..270]  = [],
    azp:     u8[..128]  = [],
    exp:     i64        = 0,
    iat:     i64        = 0,
    nbf:     i64        = 0,
    payload: u8[..4096] = [],
}

/// True when the token verified.
fn is_ok(v: const Verified&) -> bool { return v.reason == Reason.Ok; }

/// The stable lowercase name of a reason.
fn reason_name(r: Reason) -> const u8[:] {
    match r {
        Ok => { return "ok"; },
        TooLarge => { return "too_large"; },
        Malformed => { return "malformed"; },
        BadAlgorithm => { return "bad_algorithm"; },
        WrongKey => { return "wrong_key"; },
        BadSignature => { return "bad_signature"; },
        MissingExp => { return "missing_exp"; },
        MissingSub => { return "missing_sub"; },
        Expired => { return "expired"; },
        NotYetValid => { return "not_yet_valid"; },
        BadTime => { return "bad_time"; },
        WrongIssuer => { return "wrong_issuer"; },
        WrongParty => { return "wrong_party"; },
        BadConfig => { return "bad_config"; },
    }
}

fn fail(v: Verified&, r: Reason) -> Verified { v.reason = r; return v; }

fn party_allowed(list: const u8[:], azp: const u8[:]) -> bool {
    if azp.len == 0 { return false; }
    var i = 0;
    while i <= list.len {
        var j = i;
        while j < list.len && list[j] != ',' { j++; }
        var a = i;
        var b = j;
        while a < b && list[a] == ' ' { a++; }
        while b > a && list[b - 1] == ' ' { b--; }
        if b > a && list[a..b] == azp { return true; }
        i = j + 1;
    }
    return false;
}

/// The string claim `name` of a verified token, or false when it is absent or not a string.
fn claim_string(v: const Verified&, name: const u8[:]) -> u8[>..], bool {
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, error = json::parse(v.payload[..], doc, decoded);
    let s, ok = json::as_string(json::member(root, name));
    var out: u8[>..] = [];
    if !ok { return out, false; }
    out.append(s);
    return out, true;
}

/// The integer claim `name` of a verified token, or false when it is absent or not an integer.
fn claim_int(v: const Verified&, name: const u8[:]) -> i64, bool {
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, error = json::parse(v.payload[..], doc, decoded);
    return json::as_i64(json::member(root, name));
}

/// Verifies `token` at Unix time `now`. Requires an RS256 signature by the configured key, a string `sub`, an integer
/// `exp` that has not passed, `nbf` and `iat` (when present) not in the future, the exact issuer, and an `azp` in the
/// allow-list when one is set. The raw size is checked before anything is decoded. Nothing is fetched and no clock is read.
fn verify(token: const u8[:], now: i64, opts: const VerifyOptions&) -> Verified {
    var v = Verified { .. };
    var max = opts.max_token_bytes;
    if max < 1 || max > 16384 { max = 16384; }
    var leeway = opts.leeway;
    if leeway < 0 { leeway = 0; }
    if leeway > MAX_LEEWAY { leeway = MAX_LEEWAY; }
    if !opts.key.ok || opts.issuer.len == 0 { return fail(v, Reason.BadConfig); }
    if token.len > max { return fail(v, Reason.TooLarge); }
    // header.payload.signature
    var d1 = -1;
    var d2 = -1;
    for i in token.len {
        let c = token[i];
        if c == '.' { if d1 < 0 { d1 = i; } else if d2 < 0 { d2 = i; } else { return fail(v, Reason.Malformed); } }
        else if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') { return fail(v, Reason.Malformed); }
    }
    if d1 <= 0 || d2 <= d1 + 1 || d2 >= token.len - 1 { return fail(v, Reason.Malformed); }
    var header_json:  u8[>..] = [];
    var payload_json: u8[>..] = [];
    var sig:          u8[>..] = [];
    if !base64url_decode(header_json, token[0..d1]) || !base64url_decode(payload_json, token[d1 + 1..d2]) || !base64url_decode(sig, token[d2 + 1..token.len]) {
        return fail(v, Reason.Malformed);
    }
    var hdoc: json::Node[>..] = [];
    var hdec: u8[>..]         = [];
    let h, herr = json::parse(header_json[..], hdoc, hdec);
    guard h else { return fail(v, Reason.Malformed); }
    let alg, has_alg = json::as_string(json::member(h, "alg"));
    if !has_alg || alg != "RS256" { return fail(v, Reason.BadAlgorithm); }
    if json::member(h, "crit") || json::member(h, "jku") || json::member(h, "jwk") || json::member(h, "x5u") || json::member(h, "x5c") { return fail(v, Reason.BadAlgorithm); }
    if opts.key.kid.len > 0 {
        let kid, has_kid = json::as_string(json::member(h, "kid"));
        if !has_kid || kid != opts.key.kid[..] { return fail(v, Reason.WrongKey); }
    }
    // The signature covers "header.payload" exactly as sent.
    if !rsa::verify_pkcs1(opts.key.der[..], 256, token[0..d2], sig[..]) { return fail(v, Reason.BadSignature); }
    var pdoc: json::Node[>..] = [];
    var pdec: u8[>..]         = [];
    let p, perr = json::parse(payload_json[..], pdoc, pdec);
    guard p else { return fail(v, Reason.Malformed); }
    let exp, has_exp = json::as_i64(json::member(p, "exp"));
    if !has_exp { return fail(v, Reason.MissingExp); }
    let sub, has_sub = json::as_string(json::member(p, "sub"));
    if !has_sub || sub.len == 0 || sub.len > 128 { return fail(v, Reason.MissingSub); }
    let iss, has_iss = json::as_string(json::member(p, "iss"));
    if !has_iss || iss != opts.issuer[..] { return fail(v, Reason.WrongIssuer); }
    if now >= exp + leeway { return fail(v, Reason.Expired); }
    if json::member(p, "nbf") {
        let nbf, ok = json::as_i64(json::member(p, "nbf"));
        if !ok { return fail(v, Reason.BadTime); }
        if nbf > now + leeway { return fail(v, Reason.NotYetValid); }
        v.nbf = nbf;
    }
    if json::member(p, "iat") {
        let iat, ok = json::as_i64(json::member(p, "iat"));
        if !ok { return fail(v, Reason.BadTime); }
        if iat > now + leeway { return fail(v, Reason.NotYetValid); }
        v.iat = iat;
    }
    let azp, has_azp = json::as_string(json::member(p, "azp"));
    if opts.authorized_parties.len > 0 {
        if !has_azp || !party_allowed(opts.authorized_parties[..], azp) { return fail(v, Reason.WrongParty); }
    }
    if payload_json.len > 4096 { return fail(v, Reason.TooLarge); }
    if iss.len > 270 { return fail(v, Reason.Malformed); }
    v.sub.append(sub);
    v.iss.append(iss);
    v.exp = exp;
    if has_azp && azp.len <= 128 { v.azp.append(azp); }
    let sid, has_sid = json::as_string(json::member(p, "sid"));
    if has_sid && sid.len <= 128 { v.sid.append(sid); }
    v.payload.append(payload_json[..]);
    v.reason = Reason.Ok;
    return v;
}

/// Reads `exp` from a token's payload without verifying anything (for a client's own cache of a token it just received).
fn unverified_exp(token: const u8[:]) -> i64 {
    var d1 = -1;
    var d2 = -1;
    for i in token.len {
        if token[i] == '.' { if d1 < 0 { d1 = i; } else if d2 < 0 { d2 = i; } }
    }
    if d1 < 0 || d2 < 0 { return 0; }
    var payload_json: u8[>..] = [];
    if !base64url_decode(payload_json, token[d1 + 1..d2]) { return 0; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..]         = [];
    let p, err = json::parse(payload_json[..], doc, dec);
    let exp, ok = json::as_i64(json::member(p, "exp"));
    return if ok { exp } else { 0 };
}
