rustup toolchain install 1.95.0 --profile minimal
rustup component add rustfmt clippy --toolchain 1.95.0
rustup default 1.95.0
rustc --version
cargo --version
