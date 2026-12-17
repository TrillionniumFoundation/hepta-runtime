umask 022
cargo nextest run --locked --all-targets --all-features \
  --test-threads 1 --retries 0 --no-fail-fast
