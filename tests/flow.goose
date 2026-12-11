// The client against the in-memory Clerk fixture: every flow, every error key and the request shapes.
import clerk from "..";
import tls from "github.com/nicodes/goose-tls@v0.2.2";
import fixture;
import std;

var failures = 0;
let ORIGIN = "https://clerk.example.com";

fn check(what: const u8[:], good: bool) {
    if good { return; }
    failures++;
    print("FAILED: ", what, "\n");
}

fn new_client() -> clerk::Client {
    var cfg = clerk::Config { .. };
    check("config from origin", clerk::config_with_origin(ORIGIN, cfg));
    return clerk::client_new(cfg);
}

// Runs requests against the fixture until the outcome is final.
fn drive(c: clerk::Client&, s: fixture::Server&, first: clerk::Outcome, now: i64) -> clerk::Outcome {
    var o = first;
    var steps = 0;
    while o.kind == clerk::Kind.Send && steps < 8 {
        let resp = fixture::handle(s, o.request, ORIGIN);
        o = clerk::receive(c, resp, now);
        steps++;
    }
    return o;
}

fn expect_error(what: const u8[:], o: clerk::Outcome, key: clerk::ErrorKey) {
    if o.kind != clerk::Kind.Failed || o.error != key {
        failures++;
        print("FAILED: ", what, " gave kind ", clerk::kind_name(o.kind), " error ", clerk::error_name(o.error), ", wanted ", clerk::error_name(key), "\n");
    }
}

fn expect_kind(what: const u8[:], o: clerk::Outcome, kind: clerk::Kind) {
    if o.kind != kind {
        failures++;
        print("FAILED: ", what, " gave kind ", clerk::kind_name(o.kind), " (", clerk::error_name(o.error), "), wanted ", clerk::kind_name(kind), "\n");
    }
}

fn contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len > hay.len { return false; }
    for i in hay.len - needle.len + 1 { if hay[i..i + needle.len] == needle { return true; } }
    return false;
}

fn main() {
    var s = fixture::Server { .. };
    fixture::add_user(s, "ada@example.com", "ada_lovelace");
    var now: i64 = 1800000000;

    // ---- Sign-in by email ----
    var c = new_client();
    let begin = clerk::sign_in_begin(c, "ada@example.com");
    expect_kind("sign-in begins with a request", begin, clerk::Kind.Send);
    check("POST", begin.request.method[..] == "POST");
    check("URL", begin.request.url[..] == "https://clerk.example.com/v1/client/sign_ins?_is_native=true");
    check("form body", begin.request.body[..] == "identifier=ada%40example.com");
    check("API version header", contains(begin.request.headers[..], "Clerk-API-Version: 2026-05-12\n"));
    check("native header", contains(begin.request.headers[..], "x-mobile: 1\n"));
    check("no token yet", !contains(begin.request.headers[..], "Authorization"));
    let sent = drive(c, s, begin, now);
    expect_kind("a code is sent", sent, clerk::Kind.CodeSent);
    check("the client token is new", clerk::token_changed(c) && clerk::client_token(c) == "clerk-client-1");
    check("the code request carried the token", s.requests == 2 && s.last_auth[..] == "clerk-client-1");
    expect_error("a wrong code", drive(c, s, clerk::code_submit(c, "111111"), now), clerk::ErrorKey.InvalidCode);
    check("the flow survives a wrong code", clerk::in_flow(c));
    expect_error("a malformed code", clerk::code_submit(c, "12"), clerk::ErrorKey.InvalidInput);
    expect_error("a code with a symbol", clerk::code_submit(c, "12 456"), clerk::ErrorKey.InvalidInput);
    expect_error("resend too soon", clerk::code_resend(c, now + 10), clerk::ErrorKey.ResendCooldown);
    expect_kind("resend later", drive(c, s, clerk::code_resend(c, now + 31), now + 31), clerk::Kind.CodeSent);
    let done = drive(c, s, clerk::code_submit(c, "424242"), now + 40);
    expect_kind("signed in", done, clerk::Kind.Authenticated);
    check("signed in state", clerk::is_signed_in(c) && clerk::user_id(c) == "user_1" && !clerk::in_flow(c));
    expect_error("a second sign-in while signed in", clerk::sign_in_begin(c, "ada@example.com"), clerk::ErrorKey.SessionPresent);

    // ---- Minting and the cache ----
    let minted = drive(c, s, clerk::session_token_request(c, now, 10), now);
    expect_kind("a session token", minted, clerk::Kind.Token);
    let tok = clerk::session_token(c);
    check("the token is a JWT", tok.len > 20);
    let cached = clerk::session_token_request(c, now + 20, 10);
    expect_kind("served from the cache", cached, clerk::Kind.Token);
    expect_kind("fetched again when close to expiry", clerk::session_token_request(c, now + 55, 10), clerk::Kind.Send);
    expect_error("bad validity", clerk::session_token_request(c, now, 500), clerk::ErrorKey.InvalidInput);

    // ---- Restore on a new client, from the saved token ----
    let saved = clerk::client_token(c);
    var r = new_client();
    expect_kind("no token, not signed in", clerk::session_restore(r), clerk::Kind.NotSignedIn);
    check("loading a token", clerk::client_set_token(r, saved));
    check("a token with a space is refused", !clerk::client_set_token(r, "a b"));
    expect_kind("restored", drive(r, s, clerk::session_restore(r), now), clerk::Kind.Restored);
    check("restored session", clerk::is_signed_in(r) && clerk::session_id(r) == clerk::session_id(c));

    // ---- Changing the username of a signed-in user ----
    var signed_out = new_client();
    expect_error("a username change needs a session", clerk::username_update(signed_out, "grace_h"), clerk::ErrorKey.SessionExpired);
    expect_error("an empty username", clerk::username_update(c, ""), clerk::ErrorKey.InvalidUsername);
    expect_kind("a token is minted", drive(c, s, clerk::session_token_request(c, now, 0), now), clerk::Kind.Token);
    check("and cached", clerk::session_token_request(c, now, 0).kind == clerk::Kind.Token);
    let rename = clerk::username_update(c, "ada_new");
    check("the update is a PATCH of /v1/me", rename.request.method[..] == "PATCH" && contains(rename.request.url[..], "/v1/me?") && rename.request.body[..] == "username=ada_new");
    expect_kind("the username is updated", drive(c, s, rename, now), clerk::Kind.UsernameUpdated);
    check("the cached token is dropped", clerk::session_token_request(c, now, 0).kind == clerk::Kind.Send);
    expect_kind("a fresh token is minted", drive(c, s, clerk::session_token_request(c, now, 0), now), clerk::Kind.Token);
    fixture::add_user(s, "other@example.com", "taken_name");
    expect_error("a taken username", drive(c, s, clerk::username_update(c, "Taken_Name"), now), clerk::ErrorKey.UsernameTaken);
    expect_error("a name Clerk finds too short", drive(c, s, clerk::username_update(c, "ab"), now), clerk::ErrorKey.InvalidUsername);
    expect_kind("the same name again is fine", drive(c, s, clerk::username_update(c, "ada_new"), now), clerk::Kind.UsernameUpdated);
    expect_kind("still signed in", drive(c, s, clerk::session_token_request(c, now, 0), now), clerk::Kind.Token);
    expect_kind("the name is put back for the tests below", drive(c, s, clerk::username_update(c, "ada_lovelace"), now), clerk::Kind.UsernameUpdated);

    // ---- Sign-out ----
    let out = drive(c, s, clerk::sign_out(c), now);
    expect_kind("signed out", out, clerk::Kind.SignedOut);
    check("signed out state", !clerk::is_signed_in(c) && clerk::client_token(c).len == 0 && clerk::token_changed(c));
    expect_kind("the restored copy finds the session gone", drive(r, s, clerk::session_restore(r), now), clerk::Kind.NotSignedIn);
    check("the server still knows the client, so the token stays", clerk::client_token(r).len > 0);
    let stale = clerk::session_restore(r);
    expect_kind("a rejected client token", clerk::receive(r, clerk::Response { status: 401, headers: "", body: "{\"errors\":[{\"code\":\"authentication_invalid\"}]}" }, now), clerk::Kind.Failed);
    check("is forgotten", clerk::client_token(r).len == 0 && clerk::token_changed(r));
    expect_kind("signing out twice is fine", clerk::sign_out(c), clerk::Kind.SignedOut);

    // ---- Sign-in by username, and an unknown identifier ----
    var u = new_client();
    expect_kind("sign-in by username", drive(u, s, clerk::sign_in_begin(u, "Ada_Lovelace"), now), clerk::Kind.CodeSent);
    expect_kind("then the code", drive(u, s, clerk::code_submit(u, "424242"), now), clerk::Kind.Authenticated);
    var nobody = new_client();
    expect_error("unknown account", drive(nobody, s, clerk::sign_in_begin(nobody, "nobody@example.com"), now), clerk::ErrorKey.AccountNotFound);
    check("no flow after a failed begin", !clerk::in_flow(nobody));
    expect_error("empty identifier", clerk::sign_in_begin(nobody, ""), clerk::ErrorKey.InvalidInput);
    expect_error("identifier with a space", clerk::sign_in_begin(nobody, "a b"), clerk::ErrorKey.InvalidInput);
    var long: u8[>..] = [];
    for i in 300 { long.push('a'); }
    expect_error("identifier too long", clerk::sign_in_begin(nobody, long[..]), clerk::ErrorKey.InvalidInput);
    expect_error("code without a flow", clerk::code_submit(nobody, "424242"), clerk::ErrorKey.NoFlow);

    // ---- Sign-up with a username ----
    var n = new_client();
    expect_error("sign-up needs an email", clerk::sign_up_begin(n, "ada", "x"), clerk::ErrorKey.InvalidInput);
    expect_error("sign-up with an existing email", drive(n, s, clerk::sign_up_begin(n, "ada@example.com", "ada2"), now), clerk::ErrorKey.IdentifierExists);
    expect_error("sign-up with a taken username", drive(n, s, clerk::sign_up_begin(n, "new1@example.com", "ada_lovelace"), now), clerk::ErrorKey.UsernameTaken);
    let up = clerk::sign_up_begin(n, "new+one@example.com", "grace");
    check("sign-up body", up.request.body[..] == "email_address=new%2Bone%40example.com&username=grace");
    expect_kind("sign-up sends a code", drive(n, s, up, now), clerk::Kind.CodeSent);
    expect_kind("sign-up completes", drive(n, s, clerk::code_submit(n, "424242"), now), clerk::Kind.Authenticated);
    check("the new user is signed in", clerk::user_id(n) == "user_3");

    // ---- Sign-up where the username comes after the code ----
    var m = new_client();
    expect_kind("sign-up without a username", drive(m, s, clerk::sign_up_begin(m, "late@example.com", ""), now), clerk::Kind.CodeSent);
    expect_kind("the instance wants a username", drive(m, s, clerk::code_submit(m, "424242"), now), clerk::Kind.NeedsUsername);
    check("awaiting a username", clerk::awaiting_username(m) && !clerk::is_signed_in(m));
    expect_error("a taken username", drive(m, s, clerk::username_submit(m, "grace"), now), clerk::ErrorKey.UsernameTaken);
    check("still awaiting a username", clerk::awaiting_username(m));
    expect_error("an empty username", clerk::username_submit(m, ""), clerk::ErrorKey.InvalidUsername);
    let patch = clerk::username_submit(m, "hedy");
    check("PATCH", patch.request.method[..] == "PATCH" && patch.request.url[..] == "https://clerk.example.com/v1/client/sign_ups/sua_1?_is_native=true");
    expect_kind("the username completes it", drive(m, s, patch, now), clerk::Kind.Authenticated);

    // ---- A closed sign-up ----
    var w = new_client();
    s.waitlist = true;
    expect_error("waitlist", drive(w, s, clerk::sign_up_begin(w, "wait@example.com", "waiter"), now), clerk::ErrorKey.SignUpRestricted);
    s.waitlist = false;

    // ---- Cancel ----
    var k = new_client();
    expect_kind("begin", drive(k, s, clerk::sign_in_begin(k, "ada@example.com"), now), clerk::Kind.CodeSent);
    clerk::flow_cancel(k);
    check("cancelled", !clerk::in_flow(k));
    expect_error("no code after cancel", clerk::code_submit(k, "424242"), clerk::ErrorKey.NoFlow);

    // ---- Transport and server failures ----
    var t = new_client();
    let first = clerk::sign_in_begin(t, "ada@example.com");
    expect_error("no HTTP answer", clerk::transport_failed(t, false), clerk::ErrorKey.Network);
    expect_error("body too large", clerk::receive(t, clerk::Response { status: 200, headers: "", body: "x" }, now), clerk::ErrorKey.Unknown);
    let again = clerk::sign_in_begin(t, "ada@example.com");
    expect_error("429", clerk::receive(t, clerk::Response { status: 429, headers: "", body: "" }, now), clerk::ErrorKey.RateLimit);
    clerk::sign_in_begin(t, "ada@example.com");
    expect_error("500", clerk::receive(t, clerk::Response { status: 503, headers: "", body: "<html>" }, now), clerk::ErrorKey.Network);
    clerk::sign_in_begin(t, "ada@example.com");
    expect_error("not JSON", clerk::receive(t, clerk::Response { status: 200, headers: "", body: "<html>" }, now), clerk::ErrorKey.Unknown);
    s.native_disabled = true;
    expect_error("native API disabled", drive(t, s, clerk::sign_in_begin(t, "ada@example.com"), now), clerk::ErrorKey.Config);
    s.native_disabled = false;
    var big: u8[>..] = [];
    for i in 262145 { big.push('x'); }
    clerk::sign_in_begin(t, "ada@example.com");
    expect_error("response over the limit", clerk::receive(t, clerk::Response { status: 200, headers: "", body: big[..] }, now), clerk::ErrorKey.ResponseTooLarge);
    expect_error("a response with nothing pending", clerk::receive(t, clerk::Response { status: 200, headers: "", body: "{}" }, now), clerk::ErrorKey.Unknown);

    // ---- A rotated client token is picked up from any response ----
    var q = new_client();
    clerk::sign_in_begin(q, "ada@example.com");
    clerk::receive(q, clerk::Response { status: 422, headers: "HTTP/2 422\r\nAuthorization: rotated-1\r\n\r\n", body: "{\"errors\":[]}" }, now);
    check("token rotated on an error response", clerk::client_token(q) == "rotated-1");
    clerk::token_saved(q);
    clerk::sign_in_begin(q, "ada@example.com");
    clerk::receive(q, clerk::Response { status: 422, headers: "HTTP/2 100\nauthorization: old\n\nHTTP/2 422\nAuthorization: Bearer rotated-2\n", body: "{}" }, now);
    check("the last Authorization header wins, a Bearer prefix is dropped", clerk::client_token(q) == "rotated-2" && clerk::token_changed(q));

    // ---- Configuration from the publishable keys ----
    var cfg = clerk::Config { .. };
    check("production key", clerk::config_from_key("pk_live_Y2xlcmsudGVybWNhLmRlJA", cfg) && cfg.origin[..] == "https://clerk.termca.de" && cfg.live);
    check("development key", clerk::config_from_key("pk_test_bW9kZWwtZ29ibGluLTEyODMuY2xlcmsuYWNjb3VudHMuZGV2JA", cfg) && cfg.origin[..] == "https://model-goblin-1283.clerk.accounts.dev" && !cfg.live);
    let secret = str("sk", "_live_Y2xlcmsudGVybWNhLmRlJA");
    check("a secret key is refused", !clerk::config_from_key(secret[..], cfg));
    check("no prefix", !clerk::config_from_key("Y2xlcmsudGVybWNhLmRlJA", cfg));
    check("not base64", !clerk::config_from_key("pk_live_!!!!", cfg));
    check("no dollar sign", !clerk::config_from_key("pk_live_Y2xlcmsudGVybWNhLmRl", cfg));
    check("host without a dot", !clerk::config_from_key("pk_live_Y2xlcmsk", cfg));
    check("empty", !clerk::config_from_key("", cfg));
    check("https origin", clerk::config_with_origin("https://clerk.example.com", cfg));
    check("loopback http origin", clerk::config_with_origin("http://127.0.0.1:8123", cfg));
    check("other http origin refused", !clerk::config_with_origin("http://clerk.example.com", cfg));
    check("an origin with a path is refused", !clerk::config_with_origin("https://clerk.example.com/x", cfg));
    check("credentials in an origin are refused", !clerk::config_with_origin("https://a@clerk.example.com", cfg));

    if failures > 0 { print(failures, " failures\n"); exit(1); }
    print("flow: ok\n");
}
