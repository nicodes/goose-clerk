import clerk from "nicodes/goose-clerk@main";
import std;

fn main() {
    // The instance's public key, a JWK or a PEM, and its issuer (the Frontend API origin) are configuration, not secrets.
    var options = clerk::VerifyOptions { .. };
    options.issuer.append("https://clerk.example.com");
    // A JWK, a JWKS or a PEM: for example the key from https://clerk.example.com/.well-known/jwks.json.
    let key_text = "{\"kty\":\"RSA\",\"n\":\"...\",\"e\":\"AQAB\"}";
    if !clerk::key_from_text(key_text, options.key) { print("the key is not usable\n"); return; }

    let now: i64 = 1800000000;   // replace with your clock
    let token = "eyJ...";        // the bearer token of a request
    let verified = clerk::verify(token, now, options);
    if clerk::is_ok(verified) {
        // verified.sub is the user id; custom claims come from the session token template.
        let name, present = clerk::claim_string(verified, "username");
        if present { print(verified.sub[..], " is ", name[..], "\n"); }
    } else {
        print("refused: ", clerk::reason_name(verified.reason), "\n");
    }
}
