import clerk from "nicodes/goose-clerk@main";
import std;

// Stand-in for your own HTTP transport (curl, a socket, goose-tls or Aukio). It sends the request and returns the
// response; `headers` is the response header text, which carries the rotating client token.
fn transport(request: clerk::Request) -> clerk::Response {
    return clerk::Response { status: 0, headers: "", body: "" };
}

// Runs requests until the step is final: `receive` answers `Send` again when a step needs a second request.
fn run(client: clerk::Client&, first: clerk::Outcome, now: i64) -> clerk::Outcome {
    var outcome = first;
    while outcome.kind == clerk::Kind.Send {
        let response = transport(outcome.request);
        if response.status == 0 { return clerk::transport_failed(client, false); }
        outcome = clerk::receive(client, response, now);
    }
    return outcome;
}

fn main() {
    // The publishable key is public. It names the instance's Frontend API.
    var config = clerk::Config { .. };
    assert(clerk::config_from_key("pk_live_Y2xlcmsudGVybWNhLmRlJA", config));
    var client = clerk::client_new(config);
    let now: i64 = 1800000000;   // replace with your clock

    // Restore a saved session: the client token is the only thing to keep between runs.
    // clerk::client_set_token(client, saved_token);
    // run(client, clerk::session_restore(client), now);

    // Sign in with an email address or a username, then the code Clerk emails.
    let sent = run(client, clerk::sign_in_begin(client, "ada@example.com"), now);
    if sent.kind != clerk::Kind.CodeSent { print(sent.message[..], "\n"); return; }
    let done = run(client, clerk::code_submit(client, "424242"), now);
    if done.kind == clerk::Kind.Authenticated {
        // Save clerk::client_token(client) now, with private permissions, when clerk::token_changed(client).
        // Each API call gets a fresh session token (Clerk's live 60 seconds, so ask for 10 seconds of validity).
        let token = run(client, clerk::session_token_request(client, now, 10), now);
        if token.kind == clerk::Kind.Token {
            // Send "Authorization: Bearer <clerk::session_token(client)>" to your API.
            print("signed in as ", clerk::user_id(client), "\n");
        }
    }
}
