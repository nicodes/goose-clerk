// The Frontend API client: a state machine that builds requests and reads responses. The app moves the bytes.
namespace clerk;
import std;
import json;

/// The Frontend API version the client speaks.
let API_VERSION: const u8[:] = "2026-05-12";
/// A response body larger than this is refused.
let MAX_BODY: i64 = 262144;
/// The longest identifier (email address or username), code and username accepted, in bytes.
let MAX_IDENTIFIER: i64 = 254;
let MAX_USERNAME:   i64 = 64;
let MAX_CODE:       i64 = 12;
let MIN_CODE:       i64 = 4;
/// The longest client token and session token accepted, in bytes.
let MAX_CLIENT_TOKEN: i64 = 4096;
/// The longest session token accepted, in bytes (see `MAX_CLIENT_TOKEN`).
let MAX_SESSION_TOKEN: i64 = 8192;
/// Seconds to wait before a new code may be requested.
let RESEND_COOLDOWN: i64 = 30;

/// One HTTP request for the app's transport to send. The headers are "Name: value" lines; they include the client token
/// as `Authorization`, so keep them out of command lines and logs (write them to a private file).
struct Request {
    method: u8[..8] = [],
    /// The full URL, including `?_is_native=true`.
    url:     u8[..400]  = [],
    headers: u8[..4608] = [],
    /// An application/x-www-form-urlencoded body; empty for GET and for requests without a body.
    body: u8[..1200] = [],
}

/// An HTTP response as the app's transport saw it. `headers` is the response header text, as `curl --dump-header` writes
/// it (the status line and any earlier responses may be included); only `Authorization` is read.
struct Response {
    status:  i64         = 0,
    headers: const u8[:] = [],
    body:    const u8[:] = [],
}

/// What the app should do next.
enum Kind {
    /// Send `request` and give the answer to `receive` (or `transport_failed`).
    Send,
    /// A code was emailed; ask the player for it and call `code_submit`.
    CodeSent,
    /// The email is verified and the instance needs a username; call `username_submit`.
    NeedsUsername,
    /// Signed in. `session_id` and `user_id` are set.
    Authenticated,
    SignedOut,
    /// `session_restore` found a live session.
    Restored,
    /// `session_restore` found no session (no token, or it is no longer valid).
    NotSignedIn,
    /// A session token is ready in `session_token(c)`.
    Token,
    /// The signed-in user's username was changed in Clerk. The cached session token is dropped, so the next
    /// `session_token_request` mints a fresh one that carries the new username.
    UsernameUpdated,
    /// The step failed; see `error`.
    Failed,
}

/// The result of a step: what to do next (`kind`), the failure (`error` and a terminal-ready `message`) and, for `Send`, the
/// request to send.
struct Outcome {
    kind:    Kind      = Kind.Failed,
    error:   ErrorKey  = ErrorKey.None,
    message: u8[..160] = [],
    request: Request   = Request { .. },
}

enum Op {
    Idle,
    SignInCreate,
    SignInPrepare,
    SignInAttempt,
    SignUpCreate,
    SignUpPrepare,
    SignUpAttempt,
    SignUpUpdate,
    UsernameUpdate,
    Restore,
    Mint,
    Remove,
}

enum Flow { None, SignIn, SignUp }

/// The client's state. Persist `client_token(c)` when `token_changed(c)` says it moved; everything else is rebuilt by
/// `session_restore`.
struct Client {
    config:        Config     = Config { .. },
    token:         u8[..4096] = [],
    token_dirty:   bool       = false,
    session_id:    u8[..64]   = [],
    user_id:       u8[..64]   = [],
    jwt:           u8[..8192] = [],
    jwt_exp:       i64        = 0,
    op:            Op         = Op.Idle,
    flow:          Flow       = Flow.None,
    flow_id:       u8[..64]   = [],
    email_id:      u8[..64]   = [],
    sent_at:       i64        = 0,
    code_sent:     bool       = false,
    awaiting_name: bool       = false,
    min_validity:  i64        = 0,
    want_now:      i64        = 0,
}

/// A client for a configuration, signed out and with no token.
fn client_new(config: Config) -> Client {
    var c = Client { .. };
    c.config = config;
    return c;
}

fn valid_token_text(t: const u8[:], max: i64) -> bool {
    return t.len > 0 && t.len <= max && is_token_text(t);
}

/// Loads a persisted client token. False (and nothing changes) when it is empty, too long or has forbidden bytes.
fn client_set_token(c: Client&, token: const u8[:]) -> bool {
    var t = token;
    while t.len > 0 && (t[t.len - 1] == '\n' || t[t.len - 1] == '\r' || t[t.len - 1] == ' ') { t = t[0..t.len - 1]; }
    if !valid_token_text(t, MAX_CLIENT_TOKEN) { return false; }
    c.token.clear();
    c.token.append(t);
    c.token_dirty = false;
    return true;
}

/// The client token to persist (private permissions; it is a credential). Empty when signed out.
fn client_token(c: const Client&) -> const u8[:] { return c.token[..]; }

/// True when the client token changed since the app last called `token_saved`.
fn token_changed(c: const Client&) -> bool { return c.token_dirty; }
/// Marks the client token as saved; call it after writing `client_token(c)` to disk.
fn token_saved(c: Client&) { c.token_dirty = false; }

/// True when a session is active.
fn is_signed_in(c: const Client&) -> bool { return c.session_id.len > 0; }
/// The active session's id, or empty.
fn session_id(c: const Client&) -> const u8[:] { return c.session_id[..]; }
/// The signed-in user's id (the `sub` of its session tokens), or empty.
fn user_id(c: const Client&) -> const u8[:] { return c.user_id[..]; }

/// The most recent session token (see `session_token_request`). Valid only after a `Kind.Token` outcome.
fn session_token(c: const Client&) -> const u8[:] { return c.jwt[..]; }

/// True when a sign-in or sign-up is in progress.
fn in_flow(c: const Client&) -> bool { return c.flow != Flow.None; }
/// True when a sign-up waits for `username_submit`.
fn awaiting_username(c: const Client&) -> bool { return c.awaiting_name; }

fn failed(error: ErrorKey) -> Outcome {
    var o = Outcome { .. };
    o.kind = Kind.Failed;
    o.error = error;
    o.message.append(error_message(error));
    return o;
}

fn clear_flow(c: Client&) {
    c.flow = Flow.None;
    c.flow_id.clear();
    c.email_id.clear();
    c.code_sent = false;
    c.awaiting_name = false;
    c.sent_at = 0;
}

fn clear_session(c: Client&) {
    c.session_id.clear();
    c.user_id.clear();
    c.jwt.clear();
    c.jwt_exp = 0;
}

fn set_token_value(c: Client&, t: const u8[:]) {
    if c.token[..] == t { return; }
    c.token.clear();
    c.token.append(t);
    c.token_dirty = true;
}

fn forget_token(c: Client&) {
    if c.token.len == 0 { return; }
    c.token.clear();
    c.token_dirty = true;
}

// Builds a request for `path` (which starts with "/v1/").
fn build(c: Client&, method: const u8[:], path: const u8[:], form: const u8[:]) -> Outcome {
    var o = Outcome { .. };
    o.kind = Kind.Send;
    o.request.method.append(method);
    o.request.url.append(c.config.origin[..]);
    o.request.url.append(path);
    o.request.url.append("?_is_native=true");
    var h: u8[>..] = [];
    h.append("Accept: application/json\nClerk-API-Version: ");
    h.append(API_VERSION);
    h.append("\nx-mobile: 1\n");
    if method != "GET" { h.append("Content-Type: application/x-www-form-urlencoded\n"); }
    if c.token.len > 0 { h.append("Authorization: "); h.append(c.token[..]); h.append("\n"); }
    o.request.headers.append(h[..]);
    o.request.body.append(form);
    return o;
}

fn field(form: u8[>..]&, name: const u8[:], value: const u8[:]) {
    if form.len > 0 { form.push('&'); }
    form.append(name);
    form.push('=');
    form_escape(form, value);
}

fn valid_identifier(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > MAX_IDENTIFIER { return false; }
    for c in s { if c <= 32 || c == 127 { return false; } }
    return true;
}

fn valid_email(s: const u8[:]) -> bool {
    if !valid_identifier(s) { return false; }
    var at = 0;
    for c in s { if c == '@' { at++; } }
    return at == 1 && s[0] != '@' && s[s.len - 1] != '@';
}

fn valid_username(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > MAX_USERNAME { return false; }
    for c in s { if c <= 32 || c >= 127 || c == '@' { return false; } }
    return true;
}

fn valid_code(s: const u8[:]) -> bool {
    if s.len < MIN_CODE || s.len > MAX_CODE { return false; }
    for c in s { if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) { return false; } }
    return true;
}

/// Starts a sign-in. `identifier` is an email address or, when the instance enables usernames, a username. Replaces any
/// flow in progress. Answers `Send` (give the request to your transport), or `Failed` (`SessionPresent`, `InvalidInput`).
fn sign_in_begin(c: Client&, identifier: const u8[:]) -> Outcome {
    if is_signed_in(c) { return failed(ErrorKey.SessionPresent); }
    if !valid_identifier(identifier) { return failed(ErrorKey.InvalidInput); }
    clear_flow(c);
    var form: u8[>..] = [];
    field(form, "identifier", identifier);
    c.op = Op.SignInCreate;
    return build(c, "POST", "/v1/client/sign_ins", form[..]);
}

/// Starts a sign-up with an email address and, when the instance requires one, a username (empty to leave it for
/// `username_submit` after the code). Replaces any flow in progress.
fn sign_up_begin(c: Client&, email: const u8[:], username: const u8[:]) -> Outcome {
    if is_signed_in(c) { return failed(ErrorKey.SessionPresent); }
    if !valid_email(email) { return failed(ErrorKey.InvalidInput); }
    if username.len > 0 && !valid_username(username) { return failed(ErrorKey.InvalidUsername); }
    clear_flow(c);
    var form: u8[>..] = [];
    field(form, "email_address", email);
    if username.len > 0 { field(form, "username", username); }
    c.op = Op.SignUpCreate;
    return build(c, "POST", "/v1/client/sign_ups", form[..]);
}

fn prepare_request(c: Client&) -> Outcome {
    var form: u8[>..] = [];
    field(form, "strategy", "email_code");
    var path: u8[>..] = [];
    if c.flow == Flow.SignUp {
        path.append("/v1/client/sign_ups/");
        path.append(c.flow_id[..]);
        path.append("/prepare_verification");
        c.op = Op.SignUpPrepare;
    } else {
        field(form, "email_address_id", c.email_id[..]);
        path.append("/v1/client/sign_ins/");
        path.append(c.flow_id[..]);
        path.append("/prepare_first_factor");
        c.op = Op.SignInPrepare;
    }
    return build(c, "POST", path[..], form[..]);
}

/// Submits the emailed code. Answers `Send`, or `Failed` with `NoFlow` or `InvalidInput`.
fn code_submit(c: Client&, code: const u8[:]) -> Outcome {
    if c.flow == Flow.None || !c.code_sent { return failed(ErrorKey.NoFlow); }
    if !valid_code(code) { return failed(ErrorKey.InvalidInput); }
    var form: u8[>..] = [];
    field(form, "strategy", "email_code");
    field(form, "code", code);
    var path: u8[>..] = [];
    if c.flow == Flow.SignUp {
        path.append("/v1/client/sign_ups/");
        path.append(c.flow_id[..]);
        path.append("/attempt_verification");
        c.op = Op.SignUpAttempt;
    } else {
        path.append("/v1/client/sign_ins/");
        path.append(c.flow_id[..]);
        path.append("/attempt_first_factor");
        c.op = Op.SignInAttempt;
    }
    return build(c, "POST", path[..], form[..]);
}

/// Asks for a new code. `now` is the current Unix time; a code asked for less than `RESEND_COOLDOWN` seconds after the
/// last one answers `Failed` with `ResendCooldown`.
fn code_resend(c: Client&, now: i64) -> Outcome {
    if c.flow == Flow.None || c.awaiting_name { return failed(ErrorKey.NoFlow); }
    if c.code_sent && now - c.sent_at < RESEND_COOLDOWN { return failed(ErrorKey.ResendCooldown); }
    return prepare_request(c);
}

/// Supplies the username a sign-up still needs (after `NeedsUsername`).
fn username_submit(c: Client&, username: const u8[:]) -> Outcome {
    if c.flow != Flow.SignUp || !c.awaiting_name { return failed(ErrorKey.NoFlow); }
    if !valid_username(username) { return failed(ErrorKey.InvalidUsername); }
    var form: u8[>..] = [];
    field(form, "username", username);
    var path: u8[>..] = [];
    path.append("/v1/client/sign_ups/");
    path.append(c.flow_id[..]);
    c.op = Op.SignUpUpdate;
    return build(c, "PATCH", path[..], form[..]);
}

/// Changes the signed-in user's username in Clerk (`PATCH /v1/me`). Clerk enforces its own rules and uniqueness: a taken name
/// fails with `UsernameTaken` and a disallowed one with `InvalidUsername`; show `message` to the player. On `UsernameUpdated`
/// the cached session token is dropped, so ask for a new one before telling an API about the change.
fn username_update(c: Client&, username: const u8[:]) -> Outcome {
    if !is_signed_in(c) { return failed(ErrorKey.SessionExpired); }
    if !valid_username(username) { return failed(ErrorKey.InvalidUsername); }
    var form: u8[>..] = [];
    field(form, "username", username);
    c.op = Op.UsernameUpdate;
    return build(c, "PATCH", "/v1/me", form[..]);
}

/// Abandons the sign-in or sign-up in progress. Local only; Clerk expires the attempt by itself.
fn flow_cancel(c: Client&) {
    clear_flow(c);
    if c.op != Op.Remove { c.op = Op.Idle; }
}

/// Restores a session from the persisted client token. Without a token it answers `NotSignedIn` at once.
fn session_restore(c: Client&) -> Outcome {
    if c.token.len == 0 {
        var o = Outcome { .. };
        o.kind = Kind.NotSignedIn;
        return o;
    }
    c.op = Op.Restore;
    return build(c, "GET", "/v1/client", "");
}

/// A session token for the API (Clerk's tokens live 60 seconds). Answers `Token` straight from the cache when the cached
/// token has at least `min_validity` seconds left at `now`; otherwise `Send` a mint request.
fn session_token_request(c: Client&, now: i64, min_validity: i64) -> Outcome {
    if !is_signed_in(c) { return failed(ErrorKey.SessionExpired); }
    if min_validity < 0 || min_validity > 120 { return failed(ErrorKey.InvalidInput); }
    if c.jwt.len > 0 && c.jwt_exp - now >= min_validity {
        var o = Outcome { .. };
        o.kind = Kind.Token;
        return o;
    }
    c.min_validity = min_validity;
    c.want_now = now;
    var path: u8[>..] = [];
    path.append("/v1/client/sessions/");
    path.append(c.session_id[..]);
    path.append("/tokens");
    c.op = Op.Mint;
    return build(c, "POST", path[..], "");
}

/// Ends the session. Without one it answers `SignedOut` at once. On `SignedOut` the client token is forgotten as well, so
/// `token_changed` is true and the app deletes its saved token.
fn sign_out(c: Client&) -> Outcome {
    if !is_signed_in(c) {
        clear_flow(c);
        forget_token(c);
        var o = Outcome { .. };
        o.kind = Kind.SignedOut;
        return o;
    }
    var path: u8[>..] = [];
    path.append("/v1/client/sessions/");
    path.append(c.session_id[..]);
    path.append("/remove");
    c.op = Op.Remove;
    return build(c, "POST", path[..], "");
}

/// Tells the client that the transport got no HTTP answer (`too_large` when the body exceeded the limit).
fn transport_failed(c: Client&, too_large: bool) -> Outcome {
    let op = c.op;
    c.op = Op.Idle;
    if (op == Op.SignInPrepare || op == Op.SignUpPrepare) && !c.code_sent { clear_flow(c); }
    return failed(if too_large { ErrorKey.ResponseTooLarge } else { ErrorKey.Network });
}

// ---- Reading responses ----

fn map_code(code: const u8[:], param: const u8[:], status: i64) -> ErrorKey {
    if code == "form_code_incorrect" { return ErrorKey.InvalidCode; }
    if code == "form_identifier_not_found" { return ErrorKey.AccountNotFound; }
    if code == "form_param_format_invalid" {
        return if param == "username" { ErrorKey.InvalidUsername } else { ErrorKey.InvalidEmail };
    }
    if code == "verification_expired" { return ErrorKey.ExpiredCode; }
    if code == "too_many_requests" || code == "signup_rate_limit_exceeded" || code == "verification_code_too_many_attempts" || code == "verification_code_too_many_requests" { return ErrorKey.RateLimit; }
    if code == "strategy_for_user_invalid" { return ErrorKey.UnsupportedChallenge; }
    if code == "native_api_disabled" || code == "captcha_unavailable" || code == "captcha_script_failed_to_load" { return ErrorKey.Config; }
    if code == "form_identifier_exists" { return if param == "username" { ErrorKey.UsernameTaken } else { ErrorKey.IdentifierExists }; }
    if code == "form_username_invalid_length" || code == "form_username_invalid_character" || code == "form_param_nil" && param == "username" { return ErrorKey.InvalidUsername; }
    if code == "session_exists" { return ErrorKey.SessionPresent; }
    if code == "user_locked" { return ErrorKey.UserLocked; }
    if code.len >= 8 && code[0..8] == "sign_up_" && code.len >= 13 && (code[8..13] == "restr" || code[8..13] == "mode_") { return ErrorKey.SignUpRestricted; }
    if code == "authentication_invalid" || code == "resource_not_found" || code == "signed_out" || code == "client_state_invalid" { return ErrorKey.SessionExpired; }
    if code.len >= 8 && code[0..8] == "session_" { return ErrorKey.SessionExpired; }
    return ErrorKey.Unknown;
}

fn map_error(r: Response) -> ErrorKey {
    if r.status == 429 { return ErrorKey.RateLimit; }
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, error = json::parse(r.body, doc, decoded);
    let errors = json::member(root, "errors");
    var result = ErrorKey.Unknown;
    var found = false;
    if errors {
        fn each(n: json::Node&) {
            if found { return; }
            let code, ok = json::as_string(json::member(n, "code"));
            if !ok { return; }
            let param, hasp = json::as_string(json::member(json::member(n, "meta"), "param_name"));
            let k = map_code(code, if hasp { param } else { "" }, r.status);
            if k != ErrorKey.Unknown { result = k; found = true; }
        }
        json::each(errors, each);
    }
    if found { return result; }
    if r.status == 401 || r.status == 404 { return ErrorKey.SessionExpired; }
    if r.status >= 500 { return ErrorKey.Network; }
    return ErrorKey.Unknown;
}

// Picks up a rotated client token from the response headers.
fn absorb_authorization(c: Client&, headers: const u8[:]) {
    var found = false;
    let value = header_value(headers, "authorization", found);
    if !found { return; }
    var v: const u8[:] = value[..];
    if v.len >= 7 && equals_ignore_case(v[0..7], "bearer ") { v = v[7..v.len]; }
    if v.len == 0 { forget_token(c); return; }
    if valid_token_text(v, MAX_CLIENT_TOKEN) { set_token_value(c, v); }
}

// The client object of a response: the "response" member of GET /v1/client (whose "client" member is null), or the "client"
// member of every other response.
fn client_node(root: json::Node?) -> json::Node? {
    let response = json::member(root, "response");
    if json::member(response, "sessions") { return response; }
    let client = json::member(root, "client");
    if json::member(client, "sessions") { return client; }
    return null;
}

// Whether `session` (an object of the client's sessions) is active; fills id and user.
fn session_active(n: json::Node?) -> bool {
    let status, ok = json::as_string(json::member(n, "status"));
    return ok && status == "active";
}

fn session_ids(n: json::Node?, id: u8[..64]&, user: u8[..64]&) -> bool {
    let sid, a = json::as_string(json::member(n, "id"));
    let uid, b = json::as_string(json::member(json::member(n, "user"), "id"));
    if !a || !b || sid.len == 0 || sid.len > 64 || uid.len == 0 || uid.len > 64 { return false; }
    id.clear();
    id.append(sid);
    user.clear();
    user.append(uid);
    return true;
}

// Looks for session `want` (or the last active one when want is empty) among the sessions of the client object.
fn pick_session(c: Client&, client: json::Node?, want: const u8[:]) -> bool {
    let sessions = json::member(client, "sessions");
    guard sessions else { return false; }
    var chosen_id:   u8[..64] = [];
    var chosen_user: u8[..64] = [];
    var have = false;
    let last, haslast = json::as_string(json::member(client, "last_active_session_id"));
    fn each(n: json::Node&) {
        if !session_active(n) { return; }
        let sid, ok = json::as_string(json::member(n, "id"));
        if !ok { return; }
        if want.len > 0 {
            if sid != want { return; }
        } else if haslast && last.len > 0 {
            if sid != last && have { return; }
        }
        if session_ids(n, chosen_id, chosen_user) { have = true; }
    }
    if sessions { json::each(sessions, each); }
    if !have { return false; }
    if want.len == 0 && haslast && last.len > 0 && chosen_id[..] != last {
        // The last active session is not active here: take a single other active session, never guess among several.
        var count = 0;
        fn tally(n: json::Node&) { if session_active(n) { count++; } }
        if sessions { json::each(sessions, tally); }
        if count != 1 { return false; }
    }
    c.session_id.clear();
    c.session_id.append(chosen_id[..]);
    c.user_id.clear();
    c.user_id.append(chosen_user[..]);
    c.jwt.clear();
    c.jwt_exp = 0;
    return true;
}

fn success(kind: Kind) -> Outcome {
    var o = Outcome { .. };
    o.kind = kind;
    return o;
}

fn copy_short(dst: u8[..64]&, src: const u8[:]) -> bool {
    if src.len == 0 || src.len > 64 { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

/// Gives the client the answer to the request of the last `Send` outcome. `now` is the current Unix time. The result is
/// `Send` again when the step needs another request (for example the code request after a sign-in), or the final outcome.
fn receive(c: Client&, resp: Response, now: i64) -> Outcome {
    let op = c.op;
    c.op = Op.Idle;
    if op == Op.Idle { return failed(ErrorKey.Unknown); }
    if resp.body.len > MAX_BODY { return transport_failed2(c, op, ErrorKey.ResponseTooLarge); }
    absorb_authorization(c, resp.headers);
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, perr = json::parse(resp.body, doc, decoded);
    if resp.status < 200 || resp.status >= 300 {
        let k = map_error(resp);
        if k == ErrorKey.SessionExpired && (op == Op.Mint || op == Op.Restore) {
            clear_session(c);
            if op == Op.Restore { forget_token(c); }
        }
        if op == Op.Remove && k == ErrorKey.SessionExpired {
            clear_session(c);
            clear_flow(c);
            forget_token(c);
            return success(Kind.SignedOut);
        }
        if op == Op.Remove { return failed(if k == ErrorKey.Network { ErrorKey.Network } else { ErrorKey.SignOutFailed }); }
        if (op == Op.SignInPrepare || op == Op.SignUpPrepare) && !c.code_sent { clear_flow(c); }
        if op == Op.SignInCreate || op == Op.SignUpCreate { clear_flow(c); }
        return failed(k);
    }
    guard root else { return transport_failed2(c, op, ErrorKey.Unknown); }
    let client = client_node(root);
    let response = json::member(root, "response");
    match op {
        SignInCreate => {
            let id, a = json::as_string(json::member(response, "id"));
            let status, b = json::as_string(json::member(response, "status"));
            if !a || !b || !copy_short(c.flow_id, id) { return failed(ErrorKey.Unknown); }
            if status != "needs_first_factor" { clear_flow(c); return failed(ErrorKey.UnsupportedChallenge); }
            var found = false;
            fn each(n: json::Node&) {
                if found { return; }
                let strategy, ok = json::as_string(json::member(n, "strategy"));
                let eid, ok2 = json::as_string(json::member(n, "email_address_id"));
                if ok && ok2 && strategy == "email_code" && eid.len > 0 && eid.len <= 64 { c.email_id.clear(); c.email_id.append(eid); found = true; }
            }
            let factors = json::member(response, "supported_first_factors");
            if factors { json::each(factors, each); }
            if !found { clear_flow(c); return failed(ErrorKey.UnsupportedChallenge); }
            c.flow = Flow.SignIn;
            return prepare_request(c);
        },
        SignUpCreate => {
            let id, a = json::as_string(json::member(response, "id"));
            if !a || !copy_short(c.flow_id, id) { return failed(ErrorKey.Unknown); }
            c.flow = Flow.SignUp;
            return prepare_request(c);
        },
        SignInPrepare, SignUpPrepare => {
            c.code_sent = true;
            c.sent_at = now;
            return success(Kind.CodeSent);
        },
        SignInAttempt, SignUpAttempt, SignUpUpdate => {
            let status, ok = json::as_string(json::member(response, "status"));
            if !ok { return failed(ErrorKey.Unknown); }
            if status == "complete" {
                let created, has = json::as_string(json::member(response, "created_session_id"));
                if !has || created.len == 0 || !pick_session(c, client, created) {
                    clear_flow(c);
                    return failed(ErrorKey.UnsupportedChallenge);
                }
                clear_flow(c);
                return success(Kind.Authenticated);
            }
            if op != Op.SignInAttempt && status == "missing_requirements" {
                var need_username = false;
                var other = false;
                fn each(n: json::Node&) {
                    let f, ok2 = json::as_string(n);
                    if ok2 && f == "username" { need_username = true; } else { other = true; }
                }
                let missing = json::member(response, "missing_fields");
                if missing { json::each(missing, each); }
                if need_username && !other {
                    c.awaiting_name = true;
                    return success(Kind.NeedsUsername);
                }
            }
            clear_flow(c);
            return failed(ErrorKey.UnsupportedChallenge);
        },
        UsernameUpdate => {
            c.jwt.clear();
            c.jwt_exp = 0;
            return success(Kind.UsernameUpdated);
        },
        Restore => {
            if !pick_session(c, client, "") {
                clear_session(c);
                return success(Kind.NotSignedIn);
            }
            return success(Kind.Restored);
        },
        Mint => {
            let jwt, ok = json::as_string(json::member(root, "jwt"));
            if !ok || !valid_token_text(jwt, MAX_SESSION_TOKEN) { return failed(ErrorKey.Unknown); }
            let exp = unverified_exp(jwt);
            if exp <= 0 { return failed(ErrorKey.Unknown); }
            c.jwt.clear();
            c.jwt.append(jwt);
            c.jwt_exp = exp;
            if exp - now < c.min_validity { return failed(ErrorKey.SessionExpired); }
            return success(Kind.Token);
        },
        Remove => {
            clear_session(c);
            clear_flow(c);
            forget_token(c);
            return success(Kind.SignedOut);
        },
        _ => { return failed(ErrorKey.Unknown); },
    }
}

fn transport_failed2(c: Client&, op: Op, error: ErrorKey) -> Outcome {
    if (op == Op.SignInPrepare || op == Op.SignUpPrepare) && !c.code_sent { clear_flow(c); }
    return failed(error);
}

/// The stable lowercase name of an outcome kind, for logs and tests.
fn kind_name(k: Kind) -> const u8[:] {
    match k {
        Send => { return "send"; },
        CodeSent => { return "code_sent"; },
        NeedsUsername => { return "needs_username"; },
        Authenticated => { return "authenticated"; },
        SignedOut => { return "signed_out"; },
        Restored => { return "restored"; },
        NotSignedIn => { return "not_signed_in"; },
        Token => { return "token"; },
        UsernameUpdated => { return "username_updated"; },
        Failed => { return "failed"; },
    }
}
