umask 022
cargo nextest run --locked --all-targets --no-default-features \
  --test-threads 1 --retries 0 --no-fail-fast
