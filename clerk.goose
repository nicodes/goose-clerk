// goose-clerk: Clerk sessions for Goose. A sans-IO client for Clerk's Frontend API (sign up and sign in with an email code,
// session tokens, sign-out) and a verifier for Clerk session tokens. It never opens a socket and reads no clock: the app
// supplies the transport and the current Unix time.
namespace clerk;

import tls from "github.com/nicodes/goose-tls@v0.2.2";

/// The library version. goose-clerk stays v0 until its owner decides otherwise.
fn version() -> const u8[:] { return "0.1.0"; }

import .src.text;
import .src.errors;
import .src.config;
import .src.keys;
import .src.verify;
import .src.client;
