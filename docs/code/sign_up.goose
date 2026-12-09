import clerk from "nicodes/goose-clerk@main";
import std;

fn transport(request: clerk::Request) -> clerk::Response {
    return clerk::Response { status: 0, headers: "", body: "" };
}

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
    var config = clerk::Config { .. };
    assert(clerk::config_from_key("pk_test_bW9kZWwtZ29ibGluLTEyODMuY2xlcmsuYWNjb3VudHMuZGV2JA", config));
    var client = clerk::client_new(config);
    let now: i64 = 1800000000;

    // An email address, and the username when you already have it (leave it empty to ask after the code).
    let sent = run(client, clerk::sign_up_begin(client, "ada@example.com", ""), now);
    if sent.kind != clerk::Kind.CodeSent { print(sent.message[..], "\n"); return; }
    var outcome = run(client, clerk::code_submit(client, "424242"), now);
    if outcome.kind == clerk::Kind.NeedsUsername {
        // The instance requires a username and the email is verified: send one.
        outcome = run(client, clerk::username_submit(client, "ada_lovelace"), now);
    }
    if outcome.kind == clerk::Kind.Authenticated { print("signed up as ", clerk::user_id(client), "\n"); }
}
