// An in-memory fixture of Clerk's Frontend API, enough for the flows goose-clerk drives: email-code sign-in by email or
// username, sign-up with a required username, session restore, token minting and sign-out. The code is always 424242.
namespace fixture;
import clerk from "..";
import std;

let CODE = "424242";

struct User { email: u8[..64] = [], username: u8[..32] = [], id: u8[..16] = [] }

root struct Server {
    // Settings.
    require_username: bool = true,
    waitlist:         bool = false,
    native_disabled:  bool = false,
    rotate:           bool = true,
    // State.
    users:        User[..8] = [],
    kind:         i64       = 0,  // 1 sign-in, 2 sign-up
    attempt:      u8[..16]  = [],
    cur_email:    u8[..64]  = [],
    cur_name:     u8[..32]  = [],
    verified:     bool      = false,
    session:      u8[..16]  = [],
    session_user: u8[..16]  = [],
    active:       bool      = false,
    client_token: u8[..32]  = [],
    counter:      i64       = 0,
    now:          i64       = 1800000000,
    // What the last response was, and what the fixture saw.
    body:      u8[>..]    = [],
    headers:   u8[>..]    = [],
    last_auth: u8[..4200] = [],
    requests:  i64        = 0,
}

fn path_of(url: const u8[:], origin: const u8[:]) -> const u8[:] {
    var rest = url[origin.len..url.len];
    var q = 0;
    while q < rest.len && rest[q] != '?' { q++; }
    return rest[0..q];
}

fn unescape(out: u8[>..]&, s: const u8[:]) {
    var i = 0;
    while i < s.len {
        if s[i] == '%' && i + 2 < s.len + 0 {
            let h = hex(s[i + 1]);
            let l = hex(s[i + 2]);
            out.push((h * 16 + l) as! u8);
            i += 3;
        } else { out.push(s[i]); i++; }
    }
}

fn hex(c: u8) -> i64 { return if c >= '0' && c <= '9' { (c - '0') as i64 } else if c >= 'A' && c <= 'F' { (c - 'A') as i64 + 10 } else { (c - 'a') as i64 + 10 }; }

// The value of a form field, unescaped, or empty.
fn form(body: const u8[:], name: const u8[:], found: bool&) -> u8[>..] {
    var out: u8[>..] = [];
    found = false;
    var i = 0;
    while i < body.len {
        var j = i;
        while j < body.len && body[j] != '&' { j++; }
        var eq = i;
        while eq < j && body[eq] != '=' { eq++; }
        if body[i..eq] == name { unescape(out, body[eq + 1..j]); found = true; }
        i = j + 1;
    }
    return out;
}

fn eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        let x = if a[i] >= 'A' && a[i] <= 'Z' { a[i] + 32 } else { a[i] };
        let y = if b[i] >= 'A' && b[i] <= 'Z' { b[i] + 32 } else { b[i] };
        if x != y { return false; }
    }
    return true;
}

fn find_user(s: Server&, ident: const u8[:]) -> i64 {
    for i in s.users.len { if eq_ci(s.users[i].email[..], ident) || eq_ci(s.users[i].username[..], ident) { return i; } }
    return -1;
}

fn username_taken(s: Server&, name: const u8[:]) -> bool {
    for i in s.users.len { if eq_ci(s.users[i].username[..], name) { return true; } }
    return false;
}

fn client_json(s: Server&) -> u8[>..] {
    if !s.active { return str("{\"object\":\"client\",\"sessions\":[],\"last_active_session_id\":null}"); }
    return str("{\"object\":\"client\",\"sessions\":[{\"id\":\"", s.session[..], "\",\"status\":\"active\",\"user\":{\"id\":\"", s.session_user[..], "\"}}],\"last_active_session_id\":\"", s.session[..], "\"}");
}

fn reply(s: Server&, status: i64, response: const u8[:], rotate_token: bool) -> clerk::Response {
    s.body.clear();
    s.headers.clear();
    s.body.append(str("{\"response\":", response, ",\"client\":", client_json(s)[..], "}")[..]);
    s.headers.append("HTTP/2 200\ncontent-type: application/json\n");
    if rotate_token && s.rotate {
        s.counter++;
        s.client_token.clear();
        s.client_token.append(str("clerk-client-", s.counter)[..]);
        s.headers.append(str("authorization: ", s.client_token[..], "\n")[..]);
    }
    return clerk::Response { status: status, headers: s.headers[..], body: s.body[..] };
}

fn raw(s: Server&, status: i64, body: const u8[:]) -> clerk::Response {
    s.body.clear();
    s.headers.clear();
    s.body.append(body);
    return clerk::Response { status: status, headers: s.headers[..], body: s.body[..] };
}

fn error(s: Server&, status: i64, code: const u8[:], param: const u8[:]) -> clerk::Response {
    let meta = if param.len > 0 { str(",\"meta\":{\"param_name\":\"", param, "\"}") } else { str("") };
    return raw(s, status, str("{\"errors\":[{\"message\":\"x\",\"code\":\"", code, "\"", meta[..], "}]}")[..]);
}

fn begin_session(s: Server&, user: i64) {
    s.counter++;
    s.session.clear();
    s.session.append(str("sess_", s.counter)[..]);
    s.session_user.clear();
    s.session_user.append(s.users[user].id[..]);
    s.active = true;
}

fn complete(s: Server&, user: i64) -> clerk::Response {
    begin_session(s, user);
    return reply(s, 200, str("{\"id\":\"", s.attempt[..], "\",\"status\":\"complete\",\"created_session_id\":\"", s.session[..], "\"}")[..], false);
}

fn add_user(s: Server&, email: const u8[:], name: const u8[:]) -> i64 {
    var u = User { .. };
    u.email.append(email);
    u.username.append(name);
    u.id.append(str("user_", s.users.len + 1)[..]);
    s.users.push(u);
    return s.users.len - 1;
}

fn jwt(s: Server&) -> u8[>..] {
    var head: u8[>..] = [];
    var body: u8[>..] = [];
    clerk::base64url_encode(head, "{\"alg\":\"RS256\"}");
    clerk::base64url_encode(body, str("{\"exp\":", s.now + 60, ",\"sub\":\"", s.session_user[..], "\",\"sid\":\"", s.session[..], "\"}")[..]);
    return str(head[..], ".", body[..], ".c2ln");
}

/// Answers one request of the client.
fn handle(s: Server&, req: clerk::Request, origin: const u8[:]) -> clerk::Response {
    s.requests++;
    var found = false;
    s.last_auth.clear();
    let auth = clerk::header_value(req.headers[..], "authorization", found);
    if found { s.last_auth.append(auth[..]); }
    if s.native_disabled { return error(s, 403, "native_api_disabled", ""); }
    let method = req.method[..];
    let path = path_of(req.url[..], origin);
    let body = req.body[..];
    var f1 = false;
    var f2 = false;
    if method == "POST" && path == "/v1/client/sign_ins" {
        let ident = form(body, "identifier", f1);
        let u = find_user(s, ident[..]);
        if u < 0 { return error(s, 422, "form_identifier_not_found", "identifier"); }
        s.kind = 1;
        s.attempt.clear(); s.attempt.append("sia_1");
        s.cur_email.clear(); s.cur_email.append(s.users[u].email[..]);
        return reply(s, 200, "{\"id\":\"sia_1\",\"status\":\"needs_first_factor\",\"supported_first_factors\":[{\"strategy\":\"password\"},{\"strategy\":\"email_code\",\"email_address_id\":\"idn_1\"}]}", true);
    }
    if method == "POST" && path == "/v1/client/sign_ins/sia_1/prepare_first_factor" {
        let strategy = form(body, "strategy", f1);
        let eid = form(body, "email_address_id", f2);
        if strategy[..] != "email_code" || eid[..] != "idn_1" { return error(s, 422, "strategy_for_user_invalid", ""); }
        return reply(s, 200, "{\"id\":\"sia_1\",\"status\":\"needs_first_factor\"}", false);
    }
    if method == "POST" && path == "/v1/client/sign_ins/sia_1/attempt_first_factor" {
        let code = form(body, "code", f1);
        if code[..] != CODE { return error(s, 422, "form_code_incorrect", "code"); }
        return complete(s, find_user(s, s.cur_email[..]));
    }
    if method == "POST" && path == "/v1/client/sign_ups" {
        if s.waitlist { return error(s, 403, "sign_up_restricted_waitlist", ""); }
        let email = form(body, "email_address", f1);
        let name = form(body, "username", f2);
        if find_user(s, email[..]) >= 0 && eq_ci(s.users[find_user(s, email[..])].email[..], email[..]) { return error(s, 422, "form_identifier_exists", "email_address"); }
        if f2 && username_taken(s, name[..]) { return error(s, 422, "form_identifier_exists", "username"); }
        s.kind = 2;
        s.verified = false;
        s.attempt.clear(); s.attempt.append("sua_1");
        s.cur_email.clear(); s.cur_email.append(email[..]);
        s.cur_name.clear();
        if f2 { s.cur_name.append(name[..]); }
        return reply(s, 200, "{\"id\":\"sua_1\",\"status\":\"missing_requirements\"}", true);
    }
    if method == "POST" && path == "/v1/client/sign_ups/sua_1/prepare_verification" {
        return reply(s, 200, "{\"id\":\"sua_1\",\"status\":\"missing_requirements\"}", false);
    }
    if method == "POST" && path == "/v1/client/sign_ups/sua_1/attempt_verification" {
        let code = form(body, "code", f1);
        if code[..] != CODE { return error(s, 422, "form_code_incorrect", "code"); }
        s.verified = true;
        if s.require_username && s.cur_name.len == 0 {
            return reply(s, 200, "{\"id\":\"sua_1\",\"status\":\"missing_requirements\",\"missing_fields\":[\"username\"]}", false);
        }
        return complete(s, add_user(s, s.cur_email[..], s.cur_name[..]));
    }
    if method == "PATCH" && path == "/v1/client/sign_ups/sua_1" {
        let name = form(body, "username", f1);
        if username_taken(s, name[..]) { return error(s, 422, "form_identifier_exists", "username"); }
        s.cur_name.clear(); s.cur_name.append(name[..]);
        if !s.verified { return reply(s, 200, "{\"id\":\"sua_1\",\"status\":\"missing_requirements\"}", false); }
        return complete(s, add_user(s, s.cur_email[..], s.cur_name[..]));
    }
    if method == "PATCH" && path == "/v1/me" {
        if !s.active { return error(s, 401, "authentication_invalid", ""); }
        let name = form(body, "username", f1);
        if !f1 || name.len == 0 { return error(s, 422, "form_param_nil", "username"); }
        if name.len < 3 { return error(s, 422, "form_username_invalid_length", "username"); }
        for i in s.users.len {
            if eq_ci(s.users[i].id[..], s.session_user[..]) {
                if username_taken(s, name[..]) && !eq_ci(s.users[i].username[..], name[..]) { return error(s, 422, "form_identifier_exists", "username"); }
                s.users[i].username.clear();
                s.users[i].username.append(name[..]);
            }
        }
        return reply(s, 200, "{\"object\":\"user\"}", false);
    }
    if method == "GET" && path == "/v1/client" {
        if auth.len == 0 { return reply(s, 200, client_json(s)[..], true); }
        let c = client_json(s);
        s.body.clear(); s.headers.clear();
        s.body.append(str("{\"response\":", c[..], ",\"client\":null}")[..]);
        return clerk::Response { status: 200, headers: s.headers[..], body: s.body[..] };
    }
    if method == "POST" && path.len > 20 && path[0..20] == "/v1/client/sessions/" {
        let rest = path[20..path.len];
        if !s.active || rest.len < s.session.len || rest[0..s.session.len] != s.session[..] { return error(s, 404, "resource_not_found", ""); }
        let tail = rest[s.session.len..rest.len];
        if tail == "/tokens" { s.body.clear(); s.headers.clear(); s.body.append(str("{\"object\":\"token\",\"jwt\":\"", jwt(s)[..], "\"}")[..]); return clerk::Response { status: 200, headers: s.headers[..], body: s.body[..] }; }
        if tail == "/remove" { s.active = false; return reply(s, 200, "{\"status\":\"removed\"}", false); }
    }
    return error(s, 404, "resource_not_found", "");
}
