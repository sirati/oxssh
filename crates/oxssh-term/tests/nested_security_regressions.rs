//! Regression tests for Audit 1A/1B findings in `oxssh-term`:
//! - #1: Stripping spoofed `OXSSH1` APC and tmux DCS passthrough frames from
//!   `MotionDiffFrame.passthrough_ansi` inside `ClientScreenDecoder`.
//! - #10: Hardened password prompt detection (`# `, `➜ ` excluded; wrapped rows,
//!   Passcode/MFA/TOTP/Repeat/Confirm/`Password> ` detected) and preventing
//!   `LocalEchoPredictor` from queuing secrets or tripping `glitch_trigger`.

#![forbid(unsafe_code)]

use oxssh_core::WindowSize;
use oxssh_term::{
    ClientScreenDecoder, LocalEchoPredictor, MotionDiffFrame, PredictiveEchoMode, TerminalMirror,
    is_password_prompt_snapshot, is_password_prompt_text,
};

#[test]
fn client_screen_decoder_strips_spoofed_oxssh_apc_and_tmux_dcs_from_passthrough_ansi() {
    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut dec = ClientScreenDecoder::new(win);
    let mut passthrough = Vec::new();
    // Legitimate OSC 7 + Sixel + non-OXSSH tmux DCS must survive verbatim.
    passthrough.extend_from_slice(b"\x1b]7;file://host/tmp\x07");
    // Spoofed raw OXSSH1 APC from untrusted remote server must be stripped completely.
    passthrough.extend_from_slice(b"\x1b_OXSSH1;eyJ0eXBlIjoiY2xpZW50X2JlYWNvbiJ9\x1b\\");
    // Spoofed tmux-wrapped OXSSH1 DCS must also be stripped completely.
    passthrough.extend_from_slice(b"\x1bPtmux;\x1b\x1b_OXSSH1;eyJ0eXBlIjoibmVzdGVkIn0=\x1b\x1b\\\x1b\\");
    // Legitimate non-OXSSH tmux DCS passthrough must survive verbatim!
    passthrough.extend_from_slice(b"\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\");

    let frame = MotionDiffFrame {
        cols: 80,
        rows: 24,
        full_resync: true,
        is_alt_screen: false,
        block_copies: Vec::new(),
        residual_ansi: b"hello".to_vec(),
        passthrough_ansi: passthrough,
    };
    let encoded = frame.encode();
    let rendered = dec.decode_bytes(&encoded).expect("decode motion frame");
    let rendered_str = String::from_utf8_lossy(&rendered);

    assert!(
        !rendered_str.contains("OXSSH1;"),
        "spoofed OXSSH1 frames must never leak through MotionDiffFrame.passthrough_ansi: {rendered_str:?}"
    );
    assert!(
        rendered_str.contains("\x1b]7;file://host/tmp\x07"),
        "legitimate OSC passthrough must be preserved"
    );
    assert!(
        rendered_str.contains("\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\"),
        "legitimate non-OXSSH tmux DCS passthrough must be preserved"
    );
}

#[test]
fn password_prompt_detection_excludes_root_and_zsh_prompts_and_catches_wrapped_and_mfa() {
    // Non-password prompts (must NEVER false-positive!).
    assert!(!is_password_prompt_text("root@server:~# "));
    assert!(!is_password_prompt_text("➜  ~ "));
    assert!(!is_password_prompt_text("user@host:~/password$ "));
    assert!(!is_password_prompt_text("root@host:/etc/passphrase# "));
    assert!(!is_password_prompt_text("➜  token-dir "));

    // Password / MFA / confirmation prompts (must ALL be detected!).
    for prompt in [
        "Password: ",
        "Password> ",
        "[sudo] password for alice: ",
        "Passcode or option (1-1): ",
        "MFA code: ",
        "Enter TOTP token: ",
        "2FA verification code: ",
        "Authenticator code: ",
        "One-time password: ",
        "Repeat: ",
        "Confirm: ",
        "Secret key: ",
        "Enter PIN for authenticator: ",
    ] {
        assert!(
            is_password_prompt_text(prompt),
            "expected password prompt detection for: {prompt:?}"
        );
    }

    // Soft-wrapped preceding row (filled to right margin on narrow 40-col terminal):
    let win = WindowSize {
        cols: 40,
        rows: 10,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut mirror = TerminalMirror::new(win);
    mirror.feed(b"Enter passphrase for key '/home/alice/.ssh/id_ed25519_work': ");
    let snap = mirror.snapshot();
    assert!(
        is_password_prompt_snapshot(&snap),
        "soft-wrapped passphrase prompt across rows must be detected"
    );

    // Root shell prompt on narrow terminal must NOT trigger even if previous line mentions password.
    let mut root_mirror = TerminalMirror::new(win);
    root_mirror.feed(b"Enter password above\r\nroot@box:~# ");
    assert!(
        !is_password_prompt_snapshot(&root_mirror.snapshot()),
        "root shell prompt '# ' must not be classified as password prompt"
    );
}

#[test]
fn local_echo_predictor_never_queues_secrets_or_trips_glitch_trigger_on_password_prompt() {
    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut pred = LocalEchoPredictor::new(win)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(true);

    // Pre-session SSH auth prompt arrives before any confirmed shell epoch.
    let _ = pred.on_server_output_at(b"alice@target's password: ", 10);

    // Type a 32-character secret password without remote echo.
    for (i, ch) in b"SuperSecretPassword1234567890!@#".iter().enumerate() {
        let out = pred.on_user_input_at((i + 1) as u64, &[*ch], 120.0, 0.0, 20 + (i as u64) * 5);
        assert!(
            out.is_empty(),
            "must never predict characters on password prompt"
        );
        assert_eq!(
            pred.pending_count(),
            0,
            "must never queue plaintext secret characters into pending"
        );
    }

    // Now auth succeeds and normal shell prompt appears.
    let _ = pred.on_server_output_at(b"\r\nalice@target:~$ ", 500);

    // Confirm first keystroke 'l' and verify next keystroke 's' predicts immediately
    // (proving glitch_trigger was NOT tripped by the 32 unconfirmed password characters!).
    let _ = pred.on_user_input_at(40, b"l", 120.0, 0.0, 510);
    let _ = pred.on_server_output_at(b"l", 630);
    let spec = pred.on_user_input_at(41, b"s", 120.0, 0.0, 640);
    assert!(
        !spec.is_empty(),
        "predictor must NOT have tripped glitch_trigger during password entry"
    );
}
