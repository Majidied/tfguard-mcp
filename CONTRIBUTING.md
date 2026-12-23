# Contributing

1. Fork the repository and create a branch from `main`.
2. Make minimal, focused changes that keep security invariants in `SPEC.md`.
3. Run checks before opening a pull request:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

4. Open a pull request describing the change and why it is needed.
