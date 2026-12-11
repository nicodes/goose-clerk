"""Build the public documentation site into docs/ with Python's standard library.

    python tools/build_docs.py          write docs/
    python tools/build_docs.py --check  fail if docs/ is stale, a link is broken or an API item is undocumented

The API outline comes from source: every top-level fn, struct, enum and let preceded by `///` lines is public API.
"""

import argparse
from html import escape
from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SITE = "https://nicodes.github.io/goose-clerk/"
REPO = "https://github.com/nicodes/goose-clerk"

CSS = """:root{color-scheme:light dark;--bg:#fff;--fg:#1c2128;--muted:#59636e;--line:#d1d9e0;--code:#f6f8fa;--link:#0b5cad}
@media(prefers-color-scheme:dark){:root{--bg:#101419;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;--code:#161b22;--link:#6cb6ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,sans-serif}
a{color:var(--link)}header{border-bottom:1px solid var(--line)}
.wrap{max-width:60rem;margin:0 auto;padding:0 1rem}header .wrap{display:flex;gap:1.5rem;align-items:center;flex-wrap:wrap;padding-top:.75rem;padding-bottom:.75rem}
.brand{font-weight:700;text-decoration:none;color:var(--fg)}nav a{margin-right:1rem}
pre,code{background:var(--code);font:14px/1.5 ui-monospace,monospace}code{padding:.1em .3em;border-radius:4px}
pre{padding:.75rem 1rem;overflow:auto;border:1px solid var(--line);border-radius:6px}pre code{padding:0}
.api-item{border-top:1px solid var(--line);padding:.5rem 0}.api-item p{margin:.25rem 0;color:var(--muted)}
table.bench{border-collapse:collapse;font-size:14px}table.bench td,table.bench th{border:1px solid var(--line);padding:.3rem .5rem;text-align:left;vertical-align:top}
"""

# slug: (label, description)
PAGES = {
    "": ("Home", "Clerk sessions for Goose, written entirely in Goose"),
    "start": ("Quickstart", "Install Goose and import goose-clerk"),
    "guides": ("Guides", "Sign up, sign in, restore and sign out with an email code"),
    "verify": ("Verify", "Verify Clerk session tokens on a server"),
    "api": ("API", "Every public function, type and constant, generated from source"),
    "contribute": ("Contributing", "Commands for building and testing goose-clerk"),
}

ITEM = re.compile(r"^(?P<kind>fn|struct|let|enum)\s+(?P<name>\w+)(?P<rest>.*)$")


def api_items():
    """Yield (file, kind, name, signature, doc) for every top-level item; doc is None when it has no `///` comment."""
    for source in [ROOT / "clerk.goose", *sorted((ROOT / "src").glob("**/*.goose"))]:
        rel = source.relative_to(ROOT).as_posix()
        doc = []
        for line in source.read_text(encoding="utf-8").splitlines():
            if line.startswith("///"):
                doc.append(line[3:].strip())
                continue
            match = ITEM.match(line)
            if match:
                signature = line.rstrip().removesuffix("{").rstrip()
                yield rel, match["kind"], match["name"], signature, (" ".join(doc) if doc else None)
            doc = []


def nav(prefix):
    links = "".join(f'<a href="{prefix}{slug + "/" if slug else ""}">{label}</a>' for slug, (label, _) in PAGES.items())
    return links + f'<a href="{REPO}">GitHub</a>'


def shell(slug, title, description, body):
    prefix = "../" * (slug.count("/") + 1) if slug else ""
    canonical = SITE + (slug + "/" if slug else "")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="{escape(description)}">
<title>{escape(title)}</title>
<link rel="canonical" href="{canonical}">
<link rel="stylesheet" href="{prefix}assets/site.css">
</head>
<body>
<header><div class="wrap"><a class="brand" href="{prefix or "./"}">goose-clerk</a><nav>{nav(prefix)}</nav></div></header>
<main class="wrap">
{body}
</main>
</body>
</html>
"""


HOME = """<h1>goose-clerk</h1>
<p>Clerk sessions in 100% Goose: a client for Clerk's Frontend API (sign up and sign in with an email code, session tokens, sign-out) and a verifier for Clerk session tokens. Like goose-tls, it is sans-IO: it builds requests and reads responses, and your app moves the bytes with curl, goose-tls or Aukio. It reads no clock and makes no network call of its own.</p>
<p>goose-clerk is pre-release (v0) and has not been externally audited.</p>
<ul>
<li><a href="start/">Quickstart</a>: install Goose and import the library.</li>
<li><a href="guides/">Guides</a>: sign up, sign in by email or username, restore, mint tokens, sign out.</li>
<li><a href="verify/">Verify</a>: check a session token on a server.</li>
<li><a href="api/">API</a>: generated from source.</li>
<li><a href="contribute/">Contributing</a>: the Mise tasks.</li>
</ul>
"""


def snippet(name):
    return escape((ROOT / "docs" / "code" / name).read_text(encoding="utf-8").rstrip())


def start_page():
    return """<h1>Quickstart</h1>
<p>Install Goose 2026.6 (or use <code>mise use github:aardappel/goose@2026.6</code>), then import the library at a git ref in your program's root file. goose-clerk uses <a href="https://github.com/nicodes/goose-tls">goose-tls</a> for RSA and SHA-256, which the compiler fetches from the requirement in the library.</p>
<pre><code>import clerk from "nicodes/goose-clerk@v0.2.0";</code></pre>
<p>Pin a tag or a commit for reproducible builds. The client needs only a publishable key (<code>pk_live_...</code> or <code>pk_test_...</code>, a public value) and an HTTP transport. Clerk secret keys are never needed and never accepted: <code>config_from_key</code> refuses anything that is not a publishable key.</p>
"""


def guides_page():
    return f"""<h1>Guides</h1>
<h2>The shape of the client</h2>
<p>Every step has two halves. A function such as <code>sign_in_begin</code> returns an <code>Outcome</code>. When its <code>kind</code> is <code>Send</code>, send <code>outcome.request</code> (a method, a URL, "Name: value" header lines and a form body) with your own transport, then give the answer to <code>receive</code> as a <code>Response</code> (status, response header text, body). <code>receive</code> answers <code>Send</code> again when a step needs a second request, and otherwise a final outcome: <code>CodeSent</code>, <code>NeedsUsername</code>, <code>Authenticated</code>, <code>Token</code>, <code>UsernameUpdated</code>, <code>SignedOut</code>, <code>Restored</code>, <code>NotSignedIn</code> or <code>Failed</code> with an <code>ErrorKey</code> and a message ready for a terminal. When the transport gets no HTTP answer, call <code>transport_failed</code>.</p>
<p>The request headers carry the client token as <code>Authorization</code>, so write them to a private file rather than a command line. The response header text must include <code>Authorization</code> when the server sent one: Clerk rotates the client token, and <code>receive</code> picks the new value up. Save <code>client_token(client)</code> (private permissions) whenever <code>token_changed(client)</code> is true, then call <code>token_saved</code>.</p>
<h2>Sign in</h2>
<p>The identifier is an email address or, when the instance has usernames enabled, a username. The only first factor supported is the email code; a password, a second factor or a captcha answers <code>Failed</code> with <code>UnsupportedChallenge</code>. A wrong code leaves the flow open for another try. <code>code_resend</code> asks for a new code after a 30 second cooldown, and <code>flow_cancel</code> abandons the attempt.</p>
<pre><code>{snippet("sign_in.goose")}</code></pre>
<h2>Sign up</h2>
<p><code>sign_up_begin</code> takes an email address and, when you have it, a username. If the instance requires a username and you sent none, <code>receive</code> answers <code>NeedsUsername</code> after the code, and <code>username_submit</code> finishes the sign-up. A closed instance (a waitlist or invitation only) answers <code>SignUpRestricted</code>.</p>
<pre><code>{snippet("sign_up.goose")}</code></pre>
<h2>Change the username</h2>
<p><code>username_update(client, username)</code> changes the signed-in user's username in Clerk (<code>PATCH /v1/me</code>). Clerk applies its own rules and uniqueness, so a taken name answers <code>Failed</code> with <code>UsernameTaken</code> and a disallowed one with <code>InvalidUsername</code>; the message is ready to show. On <code>UsernameUpdated</code> the cached session token is dropped: call <code>session_token_request</code> for a fresh token, which carries the new <code>username</code> claim when the session token template has one, before telling your own API about the change.</p>
<h2>Restore, session tokens and sign-out</h2>
<ul>
<li><code>client_set_token</code> then <code>session_restore</code> brings back a saved session; without a token it answers <code>NotSignedIn</code> at once, and a token the server rejects is forgotten.</li>
<li><code>session_token_request(client, now, min_validity)</code> answers <code>Token</code> from the cache while the cached token has at least <code>min_validity</code> seconds left; otherwise it builds the request that mints a new 60 second token. Read it with <code>session_token(client)</code>.</li>
<li><code>sign_out</code> removes the session and forgets the client token (<code>token_changed</code> becomes true, so delete the saved file).</li>
</ul>
<h2>Limits</h2>
<p>Identifiers up to 254 bytes, usernames up to 64, codes of 4 to 12 letters or digits, client tokens up to 4096 bytes, session tokens up to 8192, response bodies up to 256 KiB. Input outside these limits answers <code>InvalidInput</code> without building a request.</p>
"""


def verify_page():
    return f"""<h1>Verify session tokens</h1>
<p>A server that accepts Clerk sessions verifies the bearer token itself, with no call to Clerk. Configure the instance's public key (a JWK, a JWKS or a PEM, all public values) and its issuer, which is exactly the Frontend API origin, for example <code>https://clerk.example.com</code>.</p>
<pre><code>{snippet("verify.goose")}</code></pre>
<p>The checks, in order:</p>
<ul>
<li>the raw token is at most <code>max_token_bytes</code> (default 8192, never more than 16384) before anything is decoded;</li>
<li>three base64url parts, a header whose <code>alg</code> is exactly <code>RS256</code> and which carries no <code>crit</code>, <code>jku</code>, <code>jwk</code>, <code>x5u</code> or <code>x5c</code>, and a <code>kid</code> equal to the key's when the key has one;</li>
<li>an RSASSA-PKCS1-v1_5 signature over SHA-256 (goose-tls), by a key of 2048 to 4096 bits;</li>
<li><code>exp</code> is present, an integer and not past (with a clock skew of at most 300 seconds), <code>sub</code> is a non-empty string, <code>iss</code> equals the issuer exactly, <code>nbf</code> and <code>iat</code> when present are integers and not in the future beyond the skew;</li>
<li>when <code>authorized_parties</code> is set, <code>azp</code> is present and in the list. Clerk's native session tokens carry no <code>azp</code>, so leave the list empty for native clients.</li>
</ul>
<p>The verified claims are on the result: <code>sub</code>, <code>sid</code>, <code>iss</code>, <code>azp</code>, <code>exp</code>, <code>iat</code>, <code>nbf</code>, and every other claim, including those from a session token template such as <code>username</code>, through <code>claim_string</code> and <code>claim_int</code>.</p>
"""


CONTRIBUTE = """<h1>Contributing</h1>
<pre><code>mise run help    # list the tasks, works offline
mise run setup   # install the pinned Goose and Python
mise run build   # type-check the library and build a native self-check
mise run test    # lint, unit tests and the documentation check
python tools/gen_fixtures.py     # rewrite the signed token fixtures in tests/data
python tools/build_docs.py       # regenerate docs/ after changing source or pages</code></pre>
<p>On Linux arm64 no Goose release binary exists, so <code>mise run setup</code> builds the pinned release tag from source, which needs git, CMake and a C++ compiler.</p>
"""


def api_page():
    parts = ["<h1>API reference</h1>", "<p>Generated from the <code>///</code> comments in the source.</p>"]
    current = None
    for rel, kind, name, signature, doc in api_items():
        if doc is None:
            continue
        if rel != current:
            current = rel
            parts.append(f"<h2><code>{escape(rel)}</code></h2>")
        parts.append(
            f'<div class="api-item" id="{escape(rel.replace("/", "-").removesuffix(".goose"))}-{escape(name)}">'
            f"<code>{escape(signature)}</code><p>{escape(doc)}</p></div>"
        )
    return "\n".join(parts)


def build():
    bodies = {"": HOME, "start": start_page(), "guides": guides_page(), "verify": verify_page(), "api": api_page(), "contribute": CONTRIBUTE}
    files = {"assets/site.css": CSS, ".nojekyll": ""}
    for slug, body in bodies.items():
        label, description = PAGES[slug]
        title = "goose-clerk" if not slug else f"{label} - goose-clerk"
        files[(slug + "/" if slug else "") + "index.html"] = shell(slug, title, description, body)
    return files


def check_links(files):
    errors = []
    for path, text in files.items():
        if not path.endswith(".html"):
            continue
        base = Path(path).parent
        for href in re.findall(r'(?:href|src)="([^"]+)"', text):
            if re.match(r"[a-z]+:", href) or href.startswith("#"):
                continue
            target = (base / href.split("#")[0]).as_posix()
            norm = str(Path(*[p for p in Path(target).parts if p != "."])) if target != "." else "."
            parts = []
            for p in Path(norm).parts:
                if p == "..":
                    parts.pop()
                else:
                    parts.append(p)
            resolved = "/".join(parts)
            if resolved in ("", "."):
                resolved = "index.html"
            elif not resolved.endswith((".html", ".css")) and not resolved.endswith("/"):
                resolved += "/index.html"
            if resolved not in files and resolved.rstrip("/") + "/index.html" not in files:
                errors.append(f"{path}: broken link {href}")
    return errors


def check_snippets():
    """Type-check each docs/code snippet against this checkout, importing the library from the repository root."""
    import shutil
    import subprocess

    staging = ROOT / ".docs-check"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir()
    errors = []
    try:
        for source in sorted((ROOT / "docs" / "code").glob("*.goose")):
            text = source.read_text(encoding="utf-8")
            pinned = re.findall(r'import clerk from "nicodes/goose-clerk@[^"]*";', text)
            if len(pinned) != 1:
                errors.append(f"{source.name} must import goose-clerk once from a git ref")
                continue
            target = staging / source.name
            target.write_text(text.replace(pinned[0], 'import clerk from "..";\nimport tls from "github.com/nicodes/goose-tls@v0.2.2";'), encoding="utf-8", newline="\n")
            result = subprocess.run(["goose", "check", "--offline", str(target)], cwd=ROOT, capture_output=True, text=True)
            if result.returncode != 0:
                errors.append(f"{source.name} does not type-check:\n{result.stdout}{result.stderr}")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = build()
    errors = check_links(files)
    if args.check:
        for path, text in files.items():
            target = DOCS / path
            if not target.exists() or target.read_text(encoding="utf-8") != text:
                errors.append(f"docs/{path} is stale; run python tools/build_docs.py")
        errors += check_snippets()
        documented = [name for _, _, name, _, doc in api_items() if doc]
        if not documented:
            errors.append("the API outline is empty")
    else:
        for path, text in files.items():
            target = DOCS / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print("documentation site ok")


if __name__ == "__main__":
    main()
