The Cargo source package includes `tests/fuzz_corpus`, which `src/fuzz_harness.rs` embeds.
The Cargo manifest in that corpus is named `Cargo.toml.seed`, because Cargo leaves a nested `Cargo.toml` out of the package.
