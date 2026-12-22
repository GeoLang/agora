use std::process::Command;

#[test]
fn the_server_does_not_start_with_a_weak_signing_secret() {
    let thirty_two_spaces = " ".repeat(32);
    for (secret, message) in [
        (None, "PLATFORM_JWT_SECRET: environment variable not found"),
        (Some(""), "PLATFORM_JWT_SECRET is empty or only whitespace"),
        (
            Some(thirty_two_spaces.as_str()),
            "PLATFORM_JWT_SECRET is empty or only whitespace",
        ),
        (
            Some("short-secret"),
            "PLATFORM_JWT_SECRET is 12 bytes, need at least 32",
        ),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agora-server"));
        command.env_remove("DATABASE_URL");
        match secret {
            Some(secret) => command.env("PLATFORM_JWT_SECRET", secret),
            None => command.env_remove("PLATFORM_JWT_SECRET"),
        };
        let output = command.output().unwrap();
        let printed = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success(), "{secret:?}");
        assert!(printed.contains(message), "{secret:?}: {printed}");
    }
}
