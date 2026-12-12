use super::*;
use std::os::unix::fs::symlink;

struct Fixture {
    dir: PathBuf,
    manager: AccessManager,
}
impl Fixture {
    fn new() -> Self {
        let mut random = [0; 12];
        getrandom::getrandom(&mut random).unwrap();
        let dir =
            std::env::temp_dir().join(format!("zx-access-{}", crate::web_security::hex(&random)));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("mihomo")).unwrap();
        let mut manager = AccessManager::new(dir.join("state.json").to_str());
        manager.script = dir.join("guard.sh");
        let script = format!(
            r#"#!/bin/sh
set -eu
cd '{}'
if [ "$1" = apply ] && [ -e fail-once ]; then rm fail-once; exit 1; fi
ssh=false; proxy=false
if [ ! -e access.conf ] || grep -q '^ssh_wan_enabled=1$' access.conf; then ssh=true; fi
if [ -e access.conf ] && grep -q '^proxy_wan_enabled=1$' access.conf; then proxy=true; fi
printf '{{"available":true,"ssh_key_only":true,"ipv4_guarded":true,"ipv6_guarded":true,"ssh_wan_effective":%s,"proxy_wan_effective":%s,"proxy_paused":false,"ssh_port":22}}\n' "$ssh" "$proxy"
"#,
            dir.display()
        );
        fs::write(&manager.script, script).unwrap();
        fs::set_permissions(&manager.script, fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir, manager }
    }
    fn auth(&self, prefixes: Value) {
        let config = json!({"mixed-port":2335,"authentication":["remote-user:ExampleStrongPass123!"],"skip-auth-prefixes":prefixes});
        fs::write(
            &self.manager.config,
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn policy_parser_has_exact_fixed_grammar() {
    for ssh in [false, true] {
        for proxy in [false, true] {
            let settings = AccessSettings {
                ssh_wan_enabled: ssh,
                proxy_wan_enabled: proxy,
            };
            assert_eq!(decode(&encode(settings)).unwrap(), settings);
        }
    }
    for value in [
        b"version=1\nssh_wan_enabled=1\nproxy_wan_enabled=0\ncommand=id\n".as_slice(),
        b"version=1\nssh_wan_enabled=$(id)\nproxy_wan_enabled=0\n",
        b"{}",
        b"",
    ] {
        assert!(decode(value).is_err());
    }
    assert!(serde_json::from_value::<AccessRequest>(
        json!({"ssh_wan_enabled":true,"proxy_wan_enabled":false,"password":"x","command":"id"})
    )
    .is_err());
}
#[test]
fn credentials_are_strong_and_avoid_config_escaping() {
    assert!(strong_proxy_credentials(
        "remote-user",
        "ExampleStrongPass123!"
    ));
    for (user, password) in [
        ("ab", "ExampleStrongPass123!"),
        ("user:name", "ExampleStrongPass123!"),
        ("remote-user", "short123"),
        ("remote-user", "aaaaaaaaaaaaaaaaaaaaaaaa"),
        ("remote-user", "Example StrongPass123!"),
        ("remote-user", "Example:StrongPass123!"),
    ] {
        assert!(!strong_proxy_credentials(user, password));
    }
}
#[test]
fn router_guard_rejects_a_different_core_configuration_directory() {
    assert!(validate_router_home(Path::new("/Plugin/meridian/mihomo")).is_ok());
    assert!(validate_router_home(Path::new("/tmp/other-mihomo")).is_err());
}
#[test]
fn actual_configuration_rejects_auth_bypass_and_multiple_credentials() {
    let fixture = Fixture::new();
    fixture.auth(json!(["127.0.0.0/8", "::1/128"]));
    assert!(proxy_config(&fixture.manager.config).ready);
    fixture.auth(json!(["0.0.0.0/0"]));
    assert!(!proxy_config(&fixture.manager.config).ready);
    fixture.auth(json!([]));
    let mut value: Value =
        serde_json::from_slice(&fs::read(&fixture.manager.config).unwrap()).unwrap();
    value["authentication"] = json!(["remote-user:ExampleStrongPass123!", "weak:weak"]);
    fs::write(&fixture.manager.config, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(!proxy_config(&fixture.manager.config).ready);
}
#[tokio::test]
async fn enable_requires_applied_authentication_and_view_contains_no_password() {
    let fixture = Fixture::new();
    let request = AccessSettings {
        ssh_wan_enabled: true,
        proxy_wan_enabled: true,
    };
    assert_eq!(fixture.manager.apply(request).await.unwrap_err().0, 400);
    assert!(!fixture.manager.path.exists());
    fixture.auth(json!(["127.0.0.0/8", "::1/128"]));
    let result = fixture.manager.apply(request).await.unwrap();
    assert_eq!(result["proxy_wan_enabled"], true);
    assert_eq!(result["proxy_password_configured"], true);
    assert!(!result.to_string().contains("ExampleStrongPass123!"));
    assert_eq!(
        fs::metadata(&fixture.manager.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
#[tokio::test]
async fn failed_firewall_apply_restores_previous_file_and_policy() {
    let fixture = Fixture::new();
    save(&fixture.manager.path, &encode(AccessSettings::default())).unwrap();
    fs::write(fixture.dir.join("fail-once"), b"1").unwrap();
    let result = fixture
        .manager
        .apply(AccessSettings {
            ssh_wan_enabled: false,
            proxy_wan_enabled: false,
        })
        .await;
    assert_eq!(result.unwrap_err().0, 503);
    assert_eq!(
        decode(&fs::read(&fixture.manager.path).unwrap()).unwrap(),
        AccessSettings::default()
    );
}
#[tokio::test]
async fn symlink_or_corrupt_policy_is_never_overwritten_or_executed() {
    let fixture = Fixture::new();
    let sentinel = fixture.dir.join("sentinel");
    fs::write(&sentinel, b"untouched").unwrap();
    symlink(&sentinel, &fixture.manager.path).unwrap();
    assert_eq!(
        fixture
            .manager
            .apply(AccessSettings::default())
            .await
            .unwrap_err()
            .0,
        503
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
    fs::remove_file(&fixture.manager.path).unwrap();
    fs::write(
        &fixture.manager.path,
        b"version=1\nssh_wan_enabled=1\nproxy_wan_enabled=$(touch injected)\n",
    )
    .unwrap();
    assert_eq!(
        fixture
            .manager
            .apply(AccessSettings::default())
            .await
            .unwrap_err()
            .0,
        503
    );
    assert!(!fixture.dir.join("injected").exists());
}
