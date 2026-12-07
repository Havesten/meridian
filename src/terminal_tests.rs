use super::*;
use crate::fakeip::{DomainRules, FakeIpPool};
use crate::proxy::AppState;
use std::{net::Ipv4Addr, path::PathBuf};

struct Fixture {
    state: Arc<AppState>,
    security: Arc<Security>,
    terminals: Arc<Terminals>,
    dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let mut random = [0; 8];
        getrandom::getrandom(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("home-terminal-{}", hex(&random)));
        std::fs::create_dir(&dir).unwrap();
        let state = Arc::new(AppState::new(
            vec![],
            vec![],
            None,
            String::new(),
            Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096)),
            Arc::new(DomainRules::new(vec![])),
            "br0".into(),
            15353,
            12345,
            Some(dir.join("state.json").to_string_lossy().into_owned()),
        ));
        state
            .initialize_admin_password("Strong-fixture-pass123!")
            .unwrap();
        let security = Security::load(state.state_path.as_deref()).unwrap();
        Self {
            state,
            security,
            terminals: Terminals::for_test_shell(),
            dir,
        }
    }

    async fn login(&self, number: u8, secure: bool) -> String {
        self.security
            .login(
                Ipv4Addr::new(192, 0, 2, number).into(),
                secure,
                "Strong-fixture-pass123!".into(),
                None,
                self.state.clone(),
            )
            .await
            .unwrap()
    }

    fn open(&self, owner: &str) -> Client {
        let reply = self.terminals.open(owner, &self.security, 80, 24).unwrap();
        assert_eq!(reply.id.len(), 64);
        assert!(reply.id.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut client = Client {
            terminals: self.terminals.clone(),
            owner: owner.into(),
            id: reply.id.clone(),
            cursor: 0,
            output: Vec::new(),
            closed: false,
        };
        client.accept(reply);
        client
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Also stop children when an assertion fails before explicit cleanup.
        self.security.revoke_all();
        for terminal in self.terminals.sessions.lock().unwrap().values() {
            terminal.stop.notify_one();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Client {
    terminals: Arc<Terminals>,
    owner: String,
    id: String,
    cursor: u64,
    output: Vec<u8>,
    closed: bool,
}

impl Client {
    fn accept(&mut self, reply: Reply) {
        assert_eq!(reply.id, self.id);
        assert!(
            !reply.truncated,
            "small interactive output must not be lost"
        );
        let bytes = STANDARD.decode(&reply.output).unwrap();
        assert_eq!(reply.cursor, self.cursor + bytes.len() as u64);
        self.cursor = reply.cursor;
        self.output.extend(bytes);
        self.closed = reply.closed;
    }

    async fn exchange(&mut self, input: &[u8], size: Option<(u16, u16)>) -> (bool, Option<String>) {
        let reply = self
            .terminals
            .io(
                &self.owner,
                IoRequest {
                    id: self.id.clone(),
                    cursor: self.cursor,
                    input: STANDARD.encode(input),
                    cols: size.map(|s| s.0),
                    rows: size.map(|s| s.1),
                },
            )
            .await
            .unwrap();
        let feedback = (reply.input_blocked, reply.input_notice.clone());
        self.accept(reply);
        feedback
    }

    fn contains(&self, needle: &[u8]) -> bool {
        self.output.windows(needle.len()).any(|w| w == needle)
    }

    async fn until(&mut self, needle: &[u8], seconds: u64) {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        while !self.contains(needle) {
            assert!(
                Instant::now() < deadline,
                "PTY did not produce {:?}; output: {:?}",
                String::from_utf8_lossy(needle),
                String::from_utf8_lossy(&self.output)
            );
            // Stay below the production per-terminal request limit.
            tokio::time::sleep(Duration::from_millis(80)).await;
            self.exchange(&[], None).await;
        }
    }

    async fn until_closed(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.closed {
            assert!(Instant::now() < deadline, "PTY did not close");
            tokio::time::sleep(Duration::from_millis(80)).await;
            self.exchange(&[], None).await;
        }
    }

    async fn close(&self) {
        self.terminals.close(&self.owner, &self.id).await.unwrap();
        assert!(self.terminals.owned(&self.owner, &self.id).is_err());
    }
}

#[tokio::test]
async fn enabled_command_guard_blocks_dangerous_lines_and_allows_quoted_text() {
    let f = Fixture::new();
    f.security.settings.write().unwrap().high_risk_command_guard = true;
    let owner = f.login(1, true).await;
    let mut client = f.open(&owner);
    let terminal = f.terminals.owned(&owner, &client.id).unwrap();
    assert!(terminal.guard.is_some());

    let (blocked, notice) = client.exchange(b"rm -rf /\n", None).await;
    assert!(blocked);
    assert!(notice.unwrap().contains("高风险"));
    client
        .exchange(b"printf '%s%s\\n' 'GUARD_' 'STILL_RUNNING'\n", None)
        .await;
    client.until(b"GUARD_STILL_RUNNING\r\n", 5).await;

    let (blocked, _) = client.exchange(b"printf '%s\\n' 'rm -rf /'\n", None).await;
    assert!(!blocked);
    client.until(b"rm -rf /\r\n", 5).await;

    let paste = b"\x1b[200~rm -rf /\x1b[201~";
    let (blocked, notice) = client.exchange(paste, None).await;
    assert!(blocked);
    assert!(notice.unwrap().contains("阻止粘贴"));
    client
        .exchange(b"printf '%s%s\\n' 'PASTE_' 'BLOCKED'\n", None)
        .await;
    client.until(b"PASTE_BLOCKED\r\n", 5).await;
    client.close().await;
}

fn status<T>(result: ApiResult<T>) -> u16 {
    result.err().expect("request unexpectedly succeeded").0
}

#[tokio::test]
async fn pty_runs_commands_resizes_interrupts_and_preserves_exit_output() {
    let f = Fixture::new();
    let owner = f.login(1, true).await;
    let mut client = f.open(&owner);
    // Split markers prevent the terminal's command echo from passing the test.
    client
        .exchange(
            b"printf '%s%s\\n' 'STDOUT_' 'OK'; printf '%s%s\\n' 'STDERR_' 'OK' >&2; stty size\n",
            None,
        )
        .await;
    client.until(b"STDOUT_OK\r\n", 5).await;
    client.until(b"STDERR_OK\r\n", 5).await;
    client.until(b"24 80\r\n", 5).await;
    client.exchange(b"stty size\n", Some((111, 37))).await;
    client.until(b"37 111\r\n", 5).await;

    client
        .exchange(
            b"printf '%s%s\\n' 'RUN_' 'START'; sleep 30; printf '%s%s\\n' 'RUN_' 'FINISHED'\n",
            None,
        )
        .await;
    client.until(b"RUN_START\r\n", 5).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    client.exchange(&[3], None).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    client
        .exchange(b"printf '%s%s\\n' 'AFTER_' 'INTERRUPT'\n", None)
        .await;
    client.until(b"AFTER_INTERRUPT\r\n", 3).await;
    assert!(!client.contains(b"RUN_FINISHED\r\n"));

    client
        .exchange(b"printf '%s%s\\n' 'FINAL_' 'OUTPUT'; exit\n", None)
        .await;
    client.until_closed().await;
    assert!(client.contains(b"FINAL_OUTPUT\r\n"));
    client.close().await;
}

#[tokio::test]
async fn close_stops_the_shell_and_its_foreground_process() {
    let f = Fixture::new();
    let owner = f.login(1, true).await;
    let mut client = f.open(&owner);
    client
        .exchange(
            b"printf '\\nCHILD:%s:' \"$$\"; sh -c 'printf \"%s\\n\" \"$$\"; printf \"%s%s\\n\" FOREGROUND_ READY; exec sleep 30'\n",
            None,
        )
        .await;
    client.until(b"FOREGROUND_READY\r\n", 5).await;
    let output = String::from_utf8_lossy(&client.output);
    let pids: Vec<u32> = output
        .lines()
        .find_map(|line| line.trim_end_matches('\r').strip_prefix("CHILD:"))
        .expect("shell and child PIDs must be on a dedicated output line")
        .split(':')
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(pids.len(), 2);
    let terminal = f.terminals.owned(&owner, &client.id).unwrap();
    client.close().await;
    assert!(terminal.output.lock().unwrap().closed);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        // A reparented zombie is already stopped; its new parent owns reaping.
        let running = pids.iter().any(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    stat.rsplit_once(')')
                        .map(|(_, tail)| tail.trim().starts_with('Z'))
                })
                == Some(false)
        });
        if !running {
            break;
        }
        assert!(Instant::now() < deadline, "terminal child survived close");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn owners_are_isolated_and_connection_limits_release_after_close() {
    let f = Fixture::new();
    let first_owner = f.login(1, true).await;
    let second_owner = f.login(2, true).await;
    let third_owner = f.login(3, true).await;
    let mut first = f.open(&first_owner);
    assert_eq!(
        status(f.terminals.open(&first_owner, &f.security, 80, 24)),
        409
    );
    let mut second = f.open(&second_owner);
    assert_eq!(
        status(f.terminals.open(&third_owner, &f.security, 80, 24)),
        429
    );
    assert_eq!(
        status(
            f.terminals
                .io(
                    &second_owner,
                    IoRequest {
                        id: first.id.clone(),
                        cursor: 0,
                        input: STANDARD.encode(b"exit\n"),
                        cols: Some(120),
                        rows: Some(40),
                    }
                )
                .await
        ),
        404
    );
    assert_eq!(
        status(f.terminals.close(&second_owner, &first.id).await),
        404
    );
    first
        .exchange(b"printf '%s%s\\n' 'OWNER_' 'ONE'\n", None)
        .await;
    first.until(b"OWNER_ONE\r\n", 5).await;
    second.exchange(&[], None).await;
    assert!(!second.contains(b"OWNER_ONE\r\n"));
    first.close().await;
    let third = f.open(&third_owner);
    second
        .exchange(b"printf '%s%s\\n' 'OWNER_' 'TWO'\n", None)
        .await;
    second.until(b"OWNER_TWO\r\n", 5).await;
    third.close().await;
    second.close().await;
}

#[tokio::test]
async fn revocation_closes_only_its_terminal_and_frees_global_capacity() {
    let f = Fixture::new();
    let first_owner = f.login(1, true).await;
    let second_owner = f.login(2, true).await;
    let third_owner = f.login(3, true).await;
    let mut first = f.open(&first_owner);
    let mut second = f.open(&second_owner);
    f.security.revoke(Some(&first_owner));
    first.until_closed().await;
    assert_eq!(
        status(f.terminals.open(&first_owner, &f.security, 80, 24)),
        401
    );
    second
        .exchange(b"printf '%s%s\\n' 'STILL_' 'AUTHORIZED'\n", None)
        .await;
    second.until(b"STILL_AUTHORIZED\r\n", 5).await;
    let mut third = f.open(&third_owner);
    assert!(f.terminals.owned(&first_owner, &first.id).is_err());
    f.security.revoke_all();
    second.until_closed().await;
    third.until_closed().await;
    second.close().await;
    third.close().await;
}

#[tokio::test]
async fn insecure_sessions_and_malformed_io_are_rejected() {
    let f = Fixture::new();
    let insecure_owner = f.login(1, false).await;
    assert_eq!(
        status(f.terminals.open(&insecure_owner, &f.security, 80, 24)),
        401
    );
    assert_eq!(
        status(f.terminals.open("unknown", &f.security, 80, 24)),
        401
    );
    let owner = f.login(2, true).await;
    assert_eq!(status(f.terminals.open(&owner, &f.security, 19, 24)), 400);
    let client = f.open(&owner);
    for (input, cols, rows, cursor, expected) in [
        ("%%%".into(), None, None, 0, 400),
        (
            STANDARD.encode(vec![b'x'; INPUT_CAP + 1]),
            None,
            None,
            0,
            413,
        ),
        (String::new(), Some(80), None, 0, 400),
        (String::new(), Some(80), Some(201), 0, 400),
        (String::new(), None, None, u64::MAX, 400),
    ] {
        assert_eq!(
            status(
                f.terminals
                    .io(
                        &owner,
                        IoRequest {
                            id: client.id.clone(),
                            cursor,
                            input,
                            cols,
                            rows,
                        }
                    )
                    .await
            ),
            expected
        );
    }
    assert_eq!(
        status(
            f.terminals
                .io(
                    &owner,
                    IoRequest {
                        id: "../invalid".into(),
                        cursor: 0,
                        input: String::new(),
                        cols: None,
                        rows: None,
                    }
                )
                .await
        ),
        404
    );
    client.close().await;
}

#[tokio::test]
async fn rejected_io_does_not_change_the_guarded_input_line() {
    let f = Fixture::new();
    f.security.settings.write().unwrap().high_risk_command_guard = true;
    let owner = f.login(4, true).await;
    let client = f.open(&owner);
    let term = f.terminals.owned(&owner, &client.id).unwrap();

    for (cursor, cols, rows) in [(0, Some(19), Some(24)), (u64::MAX, None, None)] {
        let result = f
            .terminals
            .io(
                &owner,
                IoRequest {
                    id: client.id.clone(),
                    cursor,
                    input: STANDARD.encode(b"rm -rf /"),
                    cols,
                    rows,
                },
            )
            .await;
        assert!(result.is_err());
        assert!(term.guard.as_ref().unwrap().lock().unwrap().line.is_empty());
    }
    client.close().await;
}
