use super::*;
use std::fs;
use std::os::unix::fs::DirBuilderExt;

struct Sandbox {
    service: std::path::PathBuf,
    modules: std::path::PathBuf,
}

impl Sandbox {
    fn new() -> Option<Self> {
        // The Nix shell provides a pinned library and modules. The optional
        // runtime is not necessarily installed on generic Linux build hosts.
        let lib = Path::new(abi::path());
        if !lib.is_absolute() {
            return None;
        }
        let modules = lib.parent().unwrap().join("security");
        assert!(modules.join("pam_permit.so").is_file());
        let service = std::env::temp_dir().join(format!(
            "ox-pam-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::DirBuilder::new().mode(0o700).create(&service).unwrap();
        Some(Self { service, modules })
    }

    fn check(
        &self,
        auth: &str,
        account: &str,
        session: &str,
        authenticate: bool,
    ) -> Result<Transaction> {
        let config = format!(
            "auth required {0}/pam_{auth}.so\naccount required {0}/pam_{account}.so\nsession required {0}/pam_{session}.so\n",
            self.modules.display()
        );
        self.start(&config, authenticate)
    }

    fn start(&self, config: &str, authenticate: bool) -> Result<Transaction> {
        fs::write(self.service.join("sshd"), config).unwrap();
        let dir = CString::new(self.service.as_os_str().as_encoded_bytes()).unwrap();
        Transaction::start(
            "oxssh-test",
            "192.0.2.23".parse().unwrap(),
            None,
            authenticate,
            Box::new(|_| Err(denied())),
            Some(&dir),
        )
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        for name in ["sshd", "record", "events", "environment"] {
            let _ = fs::remove_file(self.service.join(name));
        }
        let _ = fs::remove_dir(&self.service);
    }
}

#[test]
fn rejects_empty_or_nul_user_and_never_asks_system_pam() {
    for name in ["", "a\0b", "a\rb"] {
        assert!(
            Transaction::authorize(
                name,
                "127.0.0.1".parse().unwrap(),
                None,
                true,
                Box::new(|_| Err(denied()))
            )
            .is_err()
        );
    }
}

#[test]
fn isolated_stack_checks_password_account_and_session_separately() {
    let Some(s) = Sandbox::new() else { return };
    assert!(s.check("deny", "permit", "permit", true).is_err());
    assert!(s.check("permit", "deny", "permit", true).is_err());
    assert!(s.check("permit", "deny", "permit", false).is_err());
    let mut tx = s.check("permit", "permit", "deny", true).unwrap();
    assert!(tx.open(None).is_err());
    drop(tx);
    let mut tx = s.check("deny", "permit", "permit", false).unwrap();
    assert!(tx.environment().is_err());
    tx.open(Some("/dev/pts/2")).unwrap();
    assert!(tx.open(None).is_err());
    assert!(tx.environment().unwrap().is_empty());
}

#[test]
fn isolated_session_exports_environment_and_closes_with_same_metadata() {
    let Some(s) = Sandbox::new() else { return };
    // pam_exec receives only synthetic metadata and runs as the invoking
    // user. No credentials or real service files are used by this test.
    let events = s.service.join("events");
    let script = s.service.join("record");
    let env = s.service.join("environment");
    fs::write(&env, "OXSSH_TEST_VAR=synthetic\n").unwrap();
    fs::write(
        &script,
        r#"printf '%s %s %s %s\n' "$PAM_TYPE" "$PAM_USER" "$PAM_RHOST" "$PAM_TTY" >> "$1"
"#,
    )
    .unwrap();
    let config = format!(
        "auth required {0}/pam_permit.so\naccount required {0}/pam_permit.so\nsession required {0}/pam_env.so conffile=/dev/null envfile={1} readenv=1\nsession required {0}/pam_exec.so quiet /bin/sh {2} {3}\n",
        s.modules.display(),
        env.display(),
        script.display(),
        events.display()
    );
    let mut tx = s.start(&config, true).unwrap();
    tx.open(Some("/dev/pts/9")).unwrap();
    assert!(
        tx.environment()
            .unwrap()
            .contains(&("OXSSH_TEST_VAR".into(), "synthetic".into()))
    );
    let opened = "open_session oxssh-test 192.0.2.23 /dev/pts/9\n";
    assert_eq!(fs::read_to_string(&events).unwrap(), opened);
    drop(tx);
    assert_eq!(
        fs::read_to_string(&events).unwrap(),
        format!("{opened}close_session oxssh-test 192.0.2.23 /dev/pts/9\n")
    );
}

#[test]
fn callback_maps_echo_and_cleans_control_bytes_in_prompt() {
    use abi::{Message, Response};
    use zeroize::Zeroizing;
    let prompts = [
        Message {
            style: 4,
            text: c"info".as_ptr(),
        },
        Message {
            style: 2,
            text: c"visible".as_ptr(),
        },
        Message {
            style: 1,
            text: c"hidden\x1b\r".as_ptr(),
        },
    ];
    let refs = prompts.each_ref().map(ptr::from_ref);
    let mut handler: PromptHandler = Box::new(|items| {
        assert_eq!(
            items,
            vec![("visible".into(), true), ("hidden".into(), false)]
        );
        Ok(vec![
            Zeroizing::new("one".into()),
            Zeroizing::new("two".into()),
        ])
    });
    let mut result: *mut Response = ptr::null_mut();
    // SAFETY: the live arrays and handler match Linux's pam_conv ABI, and
    // every allocated response is freed as libpam would do.
    unsafe {
        let status =
            conversation::converse(3, refs.as_ptr(), &mut result, (&raw mut handler).cast());
        assert_eq!(status, 0);
        assert!((*result).text.is_null());
        for (i, want) in [c"one", c"two"].iter().enumerate() {
            let text = (*result.add(i + 1)).text;
            assert_eq!(CStr::from_ptr(text), *want);
            libc::free(text.cast());
        }
        libc::free(result.cast());
    }
}
