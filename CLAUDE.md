# Working on lsdp-static

- This repo is public: nothing about the owner's network, players, private notes or other repositories goes in it, and
  nothing that describes how the BluOS apps work inside (only what anyone can observe on the network).
- A change to what the program does (the config format, what it answers or logs, the wire format) raises `version` in
  `Cargo.toml` in the same commit: patch for a fix, minor for something new, major for a change a config or a user
  must follow. The start line in the log names the version, so a log shows which build ran.
- `cargo fmt`, `cargo clippy --all-targets` and `cargo test` clean before a commit.
