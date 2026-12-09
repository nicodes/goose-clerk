// Typed results of the client.
namespace clerk;
import std;

/// Why a step failed. The set mirrors gd-clerk's error keys where they apply.
enum ErrorKey {
    None,
    /// The code is wrong.
    InvalidCode,
    /// No account uses that identifier.
    AccountNotFound,
    /// The email address or username is malformed or not allowed.
    InvalidEmail,
    InvalidUsername,
    /// The code has expired; ask for a new one.
    ExpiredCode,
    /// A new code was asked for too soon.
    ResendCooldown,
    RateLimit,
    /// No HTTP answer came, or the server failed.
    Network,
    /// Configuration is invalid, or the Native API is disabled for the instance.
    Config,
    /// The instance asks for a step this client does not support (a password, a second factor, a captcha...).
    UnsupportedChallenge,
    /// The session or the client token is no longer valid.
    SessionExpired,
    Cancelled,
    Unknown,
    /// Sign-out could not be confirmed.
    SignOutFailed,
    /// A session is already present; sign out first.
    SessionPresent,
    /// There is no sign-in or sign-up in progress.
    NoFlow,
    /// An account already uses that email address or username.
    IdentifierExists,
    UsernameTaken,
    UserLocked,
    /// Sign-up is closed for this instance (a waitlist or an invitation-only mode).
    SignUpRestricted,
    ResponseTooLarge,
    /// The input is empty, too long or has forbidden bytes; no request was built.
    InvalidInput,
}

/// A short default message for an error key, suitable for a terminal.
fn error_message(k: ErrorKey) -> const u8[:] {
    match k {
        None => { return ""; },
        InvalidCode => { return "The verification code is invalid."; },
        AccountNotFound => { return "No account uses that email address or username."; },
        InvalidEmail => { return "The email address or username is not valid."; },
        InvalidUsername => { return "That username is not allowed."; },
        ExpiredCode => { return "The verification code has expired. Ask for a new one."; },
        ResendCooldown => { return "Wait before requesting another code."; },
        RateLimit => { return "Too many requests. Try again later."; },
        Network => { return "Network error. Try again."; },
        Config => { return "Configuration is invalid, or the Clerk Native API is disabled for this instance."; },
        UnsupportedChallenge => { return "This verification step is not supported."; },
        SessionExpired => { return "The session is no longer valid. Sign in again."; },
        Cancelled => { return "The request was cancelled."; },
        Unknown => { return "The request failed."; },
        SignOutFailed => { return "Sign-out could not be confirmed."; },
        SessionPresent => { return "A session is already present. Sign out first."; },
        NoFlow => { return "No sign-in or sign-up is in progress."; },
        IdentifierExists => { return "An account already uses that email address."; },
        UsernameTaken => { return "That username is taken."; },
        UserLocked => { return "This account is locked."; },
        SignUpRestricted => { return "Sign-up is not open for this instance. Ask to be added to the waitlist."; },
        ResponseTooLarge => { return "The response was too large."; },
        InvalidInput => { return "The input is empty, too long or has forbidden characters."; },
    }
}

/// The stable lowercase name of an error key, for logs and tests.
fn error_name(k: ErrorKey) -> const u8[:] {
    match k {
        None => { return "none"; },
        InvalidCode => { return "invalid_code"; },
        AccountNotFound => { return "account_not_found"; },
        InvalidEmail => { return "invalid_email"; },
        InvalidUsername => { return "invalid_username"; },
        ExpiredCode => { return "expired_code"; },
        ResendCooldown => { return "resend_cooldown"; },
        RateLimit => { return "rate_limit"; },
        Network => { return "network"; },
        Config => { return "config"; },
        UnsupportedChallenge => { return "unsupported_challenge"; },
        SessionExpired => { return "session_expired"; },
        Cancelled => { return "cancelled"; },
        Unknown => { return "unknown"; },
        SignOutFailed => { return "sign_out_failed"; },
        SessionPresent => { return "session_present"; },
        NoFlow => { return "no_flow"; },
        IdentifierExists => { return "identifier_exists"; },
        UsernameTaken => { return "username_taken"; },
        UserLocked => { return "user_locked"; },
        SignUpRestricted => { return "sign_up_restricted"; },
        ResponseTooLarge => { return "response_too_large"; },
        InvalidInput => { return "invalid_input"; },
    }
}
