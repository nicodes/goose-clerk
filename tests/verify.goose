// Session-token verification against signed fixtures: one valid token, and a token for every way to be refused.
import clerk from "..";
import tls from "github.com/nicodes/goose-tls@v0.2.2";
import support;
import std;

let FILE = embed_file("data/jwt.txt");
let NOW: i64 = 1800000000;

var failures = 0;

fn check(what: const u8[:], good: bool) {
    if good { return; }
    failures++;
    print("FAILED: ", what, "\n");
}

fn options(key_text: const u8[:]) -> clerk::VerifyOptions {
    var o = clerk::VerifyOptions { .. };
    o.issuer.append("https://clerk.example.com");
    check("the key parses", clerk::key_from_text(key_text, o.key));
    return o;
}

fn expect(name: const u8[:], opts: clerk::VerifyOptions, want: clerk::Reason) {
    let v = clerk::verify(support::fixture(FILE, name), NOW, opts);
    if v.reason != want {
        failures++;
        print("FAILED: ", name, " gave ", clerk::reason_name(v.reason), ", wanted ", clerk::reason_name(want), "\n");
    }
}

fn main() {
    var opts = options(support::fixture(FILE, "jwk"));
    expect("valid", opts, clerk::Reason.Ok);
    expect("valid_no_times", opts, clerk::Reason.Ok);
    expect("expired", opts, clerk::Reason.Expired);
    expect("missing_exp", opts, clerk::Reason.MissingExp);
    expect("string_exp", opts, clerk::Reason.MissingExp);
    expect("missing_sub", opts, clerk::Reason.MissingSub);
    expect("empty_sub", opts, clerk::Reason.MissingSub);
    expect("wrong_iss", opts, clerk::Reason.WrongIssuer);
    expect("iss_slash", opts, clerk::Reason.WrongIssuer);
    expect("missing_iss", opts, clerk::Reason.WrongIssuer);
    expect("wrong_alg", opts, clerk::Reason.BadAlgorithm);
    expect("alg_none", opts, clerk::Reason.BadAlgorithm);
    expect("alg_rs512", opts, clerk::Reason.BadAlgorithm);
    expect("crit_header", opts, clerk::Reason.BadAlgorithm);
    expect("bad_signature", opts, clerk::Reason.BadSignature);
    expect("tampered", opts, clerk::Reason.BadSignature);
    expect("wrong_kid", opts, clerk::Reason.WrongKey);
    expect("no_kid", opts, clerk::Reason.WrongKey);
    expect("not_yet_valid", opts, clerk::Reason.NotYetValid);
    expect("future_iat", opts, clerk::Reason.NotYetValid);
    expect("string_nbf", opts, clerk::Reason.BadTime);
    expect("oversized", opts, clerk::Reason.TooLarge);
    expect("not_json", opts, clerk::Reason.Malformed);
    expect("two_parts", opts, clerk::Reason.Malformed);
    expect("four_parts", opts, clerk::Reason.Malformed);

    // The claims of the valid token.
    let v = clerk::verify(support::fixture(FILE, "valid"), NOW, opts);
    check("sub", v.sub[..] == "user_test");
    check("sid", v.sid[..] == "sess_test");
    check("iss", v.iss[..] == "https://clerk.example.com");
    check("azp", v.azp[..] == "https://app.example.com");
    check("exp", v.exp == NOW + 50);
    let name, has = clerk::claim_string(v, "username");
    check("custom claim username", has && name[..] == "ada_lovelace");
    let _, none = clerk::claim_string(v, "missing");
    check("absent claim", !none);
    let version, hv = clerk::claim_int(v, "v");
    check("integer claim", hv && version == 2);

    // Time: the skew is bounded, and a token is refused once exp + leeway has passed.
    let at_exp = clerk::verify(support::fixture(FILE, "valid"), NOW + 50 + 4, opts);
    check("inside the leeway", at_exp.reason == clerk::Reason.Ok);
    let past = clerk::verify(support::fixture(FILE, "valid"), NOW + 50 + 5, opts);
    check("past the leeway", past.reason == clerk::Reason.Expired);
    var wide = opts;
    wide.leeway = 100000;
    let clamped = clerk::verify(support::fixture(FILE, "valid"), NOW + 50 + 301, wide);
    check("leeway is clamped to 300 seconds", clamped.reason == clerk::Reason.Expired);
    let early = clerk::verify(support::fixture(FILE, "valid"), NOW - 14, opts);
    check("iat and nbf inside the leeway", early.reason == clerk::Reason.Ok);
    let too_early = clerk::verify(support::fixture(FILE, "valid"), NOW - 16, opts);
    check("iat beyond the leeway", too_early.reason == clerk::Reason.NotYetValid);

    // The authorized-party allow-list.
    var parties = opts;
    parties.authorized_parties.append("https://other.example.com, https://app.example.com");
    expect("valid", parties, clerk::Reason.Ok);
    expect("wrong_azp", parties, clerk::Reason.WrongParty);
    expect("no_azp", parties, clerk::Reason.WrongParty);
    expect("no_azp", opts, clerk::Reason.Ok);

    // The size limit is configurable but never above 16 KiB.
    var small = opts;
    small.max_token_bytes = 100;
    expect("valid", small, clerk::Reason.TooLarge);
    var huge = opts;
    huge.max_token_bytes = 1000000;
    expect("oversized", huge, clerk::Reason.TooLarge);

    // Configuration problems are refused rather than defaulted.
    var no_issuer = opts;
    no_issuer.issuer.clear();
    expect("valid", no_issuer, clerk::Reason.BadConfig);
    var no_key = clerk::VerifyOptions { .. };
    no_key.issuer.append("https://clerk.example.com");
    expect("valid", no_key, clerk::Reason.BadConfig);

    // Another key refuses the token.
    expect("valid", options(support::fixture(FILE, "other_jwk")), clerk::Reason.BadSignature);

    // Key forms: JWK, JWKS, PEM SPKI and PKCS#1 all verify the same token. A PEM has no key id, so the kid is not checked.
    expect("valid", options(support::fixture(FILE, "jwks")), clerk::Reason.Ok);
    expect("valid", options(support::fixture(FILE, "pem_spki")), clerk::Reason.Ok);
    expect("valid", options(support::fixture(FILE, "pem_pkcs1")), clerk::Reason.Ok);
    expect("wrong_kid", options(support::fixture(FILE, "pem_spki")), clerk::Reason.Ok);
    var weak = clerk::Key { .. };
    check("a 1008-bit key is refused", !clerk::key_from_jwk(support::fixture(FILE, "small_jwk"), weak));
    check("garbage is not a key", !clerk::key_from_text("not a key", weak));
    check("a truncated PEM is not a key", !clerk::key_from_pem("-----BEGIN PUBLIC KEY-----\nAAAA\n", weak));
    check("an empty key is refused", !clerk::key_from_text("", weak));

    if failures > 0 { print(failures, " failures\n"); exit(1); }
    print("verify: ok\n");
}
