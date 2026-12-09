<!-- Generated from private documentation source. Do not edit directly. Source SHA256: fe2d4396180dfdd646f6578a51d19ca89165c7c0dbb5028aee20fd5ae9c8d3f4 -->

# goose-clerk

goose-clerk is Clerk sessions for [Goose](https://github.com/aardappel/goose), written entirely in Goose. It has two halves: a client for Clerk's Frontend API (sign up and sign in with an email code, session tokens, sign-out) and a verifier for Clerk session tokens. Like goose-tls, it is sans-IO: it builds requests and reads responses, and your app moves the bytes with curl, goose-tls or Aukio. It reads no clock, makes no network call of its own and never needs a Clerk secret key.

goose-clerk is pre-release (v0) and has not been externally audited.

## Use

Import the library at a git ref in your program's root file. It uses [goose-tls](https://github.com/nicodes/goose-tls) for RSA and SHA-256.

```goose
import clerk from "nicodes/goose-clerk@v0.1.0";

fn main() {
    var config = clerk::Config { .. };
    assert(clerk::config_from_key("pk_live_Y2xlcmsudGVybWNhLmRlJA", config));   // a publishable key
    var client = clerk::client_new(config);
    let now: i64 = 1800000000;                                                   // your clock

    var outcome = clerk::sign_in_begin(client, "ada@example.com");   // an email address or a username
    while outcome.kind == clerk::Kind.Send {
        // Send outcome.request (method, url, header lines, form body) with your transport, then:
        outcome = clerk::receive(client, clerk::Response { status: 200, headers: "", body: "{}" }, now);
    }
    // CodeSent: ask for the emailed code, then clerk::code_submit(client, code) the same way.
}
```

The client signs in with an email or username and the email-code factor, signs up with an email (and a username when the instance requires one), resends and cancels, restores a session from a saved client token, mints 60-second session tokens (cached until close to expiry) and signs out. Results are typed, with error keys such as `InvalidCode`, `AccountNotFound`, `RateLimit` and `SignUpRestricted`. Inputs have strict limits. The client token is a credential: persist it with private permissions, and keep request headers off command lines.

To verify a session token on a server, give `clerk::verify` the instance's public key (a JWK, a JWKS or a PEM) and its issuer. It requires an RS256 signature, `exp` and `sub`, the exact issuer and sane `nbf` and `iat`, bounds the raw size and the clock skew, and can check `azp` against an allow-list. The verified claims, including custom ones such as `username`, come back on the result.

Pin a tag or a commit for reproducible builds. Documentation: https://nicodes.github.io/goose-clerk/

## Develop

```sh
mise run help    # list the tasks, works offline
mise run setup   # install the pinned Goose and Python
mise run build   # type-check and build the native self-check
mise run test    # formatting, unit tests and documentation check
```

On Linux arm64 no Goose release binary exists, so `mise run setup` builds the pinned release tag from source; that needs git, CMake and a C++ compiler.
