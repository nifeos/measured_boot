# measured_boot

[![check](https://github.com/nifeos/measured_boot/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nifeos/measured_boot/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/nifeos/measured_boot/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/nifeos/measured_boot/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/nifeos/measured_boot#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.88%2B-blue.svg)](https://github.com/nifeos/measured_boot/blob/main/Cargo.toml)

Measured boot turns a boot-time hash into a decision. A build measures the programs it packs into
a boot archive and records their digests beside it. A loader carries two of those digests down the
command line, and the kernel hashes the bytes it is about to enter itself and compares the result
with the loader's word and with the table compiled into it. This crate holds the table's format,
the comparison, and the wire form of the two digests a loader passes down. It is `no_std`, and it
has two dependencies: `sha256_digest` for the hash and the digest text, and `static_elf` for the
parse that tells a loadable program from a damaged one.

## What it does

- A trust root: `Measurement` and the manifest text that `manifest_entries` reads. Each entry names
  a program and the SHA-256 its bytes must hash to. A manifest line is a name, one or more spaces,
  and the digest as `digest_text` writes it: `sha256:` and 64 lowercase hexadecimal digits. The
  build that packs the archive writes the manifest; this crate only reads it.
- The comparison: `verify` hashes bytes and checks them against a compiled-in table,
  `verify_digest` checks a digest the caller already has, and `verify_in_manifest` checks bytes
  against a table read at boot. Each refuses a program that the table names more than once, and
  `verify_in_manifest` also refuses one with a damaged line.
- The verdict: `verdict` combines the comparison with an ELF (Executable and Linkable Format)
  parse, so a loader gets a loadable image, a refusal, or the absence of the entry.
- The wire form: `loader_digests` encodes and parses the two digests a loader passes down.

## Using the crate

The crate is not on crates.io. Take it from this repository:

```sh
cargo add --git https://github.com/nifeos/measured_boot measured_boot
```

`cargo doc --no-deps --open` in a clone builds the documentation of every item.

## EXAMPLES

```rust
use measured_boot::{Measurement, digest_text, manifest_entries, sha256, verify, verify_in_manifest};

// A trust root is a list of names and the digests their bytes must hash to.
let root = [Measurement { name: "progenitor", digest: sha256(b"the program") }];
assert!(verify(&root, "progenitor", b"the program").is_ok());
assert!(verify(&root, "progenitor", b"a tampered program").is_err());

// A manifest is the same table as text, one entry per line, and a `#` line is a comment.
let digest = digest_text(&sha256(b"the program"));
let text = std::format!("# a comment\nprogenitor {}\n", std::str::from_utf8(&digest).unwrap());
let mut entries = manifest_entries(&text);
assert_eq!(entries.next().unwrap().unwrap().0, "progenitor");
assert!(entries.next().is_none());

// A name gets a digest only from exactly one good line, so a second line for it is a refusal.
assert!(verify_in_manifest(&text, "progenitor", b"the program").is_ok());
let twice = std::format!("{text}{text}");
assert!(verify_in_manifest(&twice, "progenitor", b"the program").is_err());
```

```rust
use measured_boot::loader_digests::{self, LoaderDigests};
use measured_boot::sha256;

// A loader places the two recorded digests on the command line it already writes.
let digests = LoaderDigests { progenitor: sha256(b"the program"), base: sha256(b"the table") };
let mut out = [0u8; loader_digests::MAXIMUM_BYTES];
let n = loader_digests::encode(&digests, &mut out);
let words = core::str::from_utf8(&out[..n]).unwrap();

// A reader takes them apart by key, from anywhere on the line.
let line = std::format!("boot-slot=1 {words} boot-medium=nvme");
assert_eq!(loader_digests::parse(&line), Ok(digests));
```

The kernel side judges two archive entries, the progenitor (the boot program) and the measurement
table. It hashes each one and compares the hash with the loader's word and then with the trust root
compiled into the kernel. The table then vouches for every other program:

```rust
use measured_boot::loader_digests::{self, LoaderDigests};
use measured_boot::{
    Measurement, PROGENITOR, PROGRAM_MEASUREMENTS, digest_text, sha256, verify_digest,
    verify_in_manifest,
};

// The build measures each program, writes the table, and compiles the trust root into the kernel.
let (progenitor, service) = (b"the boot program", b"a service");
let entry = |name: &str, bytes: &[u8]| {
    std::format!("{name} {}\n", std::str::from_utf8(&digest_text(&sha256(bytes))).unwrap())
};
let table = entry(PROGENITOR, progenitor) + &entry("service", service);
let root = [
    Measurement { name: PROGENITOR, digest: sha256(progenitor) },
    Measurement { name: PROGRAM_MEASUREMENTS, digest: sha256(table.as_bytes()) },
];

// The loader copies the two recorded digests onto the command line.
let recorded = LoaderDigests { progenitor: root[0].digest, base: root[1].digest };
let mut out = [0u8; loader_digests::MAXIMUM_BYTES];
let n = loader_digests::encode(&recorded, &mut out);
let line = core::str::from_utf8(&out[..n]).unwrap();

// The kernel hashes each entry itself, and any difference halts the boot.
let words = loader_digests::parse(line).unwrap();
let measured = sha256(progenitor);
assert_eq!(measured, words.progenitor);
assert!(verify_digest(&root, PROGENITOR, &measured).is_ok());
let measured = sha256(table.as_bytes());
assert_eq!(measured, words.base);
assert!(verify_digest(&root, PROGRAM_MEASUREMENTS, &measured).is_ok());

// Only now is the table's word on another program worth asking for.
assert!(verify_in_manifest(&table, "service", service).is_ok());
```

## What is proven

The host tests cover the accept and refuse paths of the comparison, the manifest parser, the
loader words and the three error messages. A test builds a small ELF image by hand and checks that
substituted bytes come back refused, an absent entry does not, and bytes the table vouches for
that are not an ELF report neither refusal.

Nothing here is machine-checked. The proofs badge reports the shared proof workflow, which finds no
harness here, so the parts of the stranger test about Kani and falsification patches do not apply.
No Kani harness, no falsification patch and no fuzz target exist, because the crate has no `unsafe`,
its parsers are short, and the digest parser belongs to `sha256_digest`, which proves it. Read
[src/loader_digests.md](src/loader_digests.md) for the design of the wire form.

## Building and testing

The build needs a Rust toolchain, which [rustup](https://rustup.rs) installs, and the tests need a C
linker; on Ubuntu the package `build-essential` provides one.

```sh
cargo test
rustup target add aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf x86_64-unknown-none
cargo build --lib --target aarch64-unknown-none-softfloat
cargo build --lib --target riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none
```

## BUGS

- The crate supports only 64-bit targets. `verdict` calls `static_elf::Elf::parse`, which
  `static_elf` defines for `aarch64`, `riscv64` and `x86_64` alone, so a build for any other
  architecture fails to compile.
- The crate has no proof harness and no falsification patch. It carries no arithmetic or pointer
  work for Kani to check, and `sha256_digest` owns the hash, which rests on published test vectors,
  and the digest text, which it proves.
- The crate has no fuzz target. With no `unsafe` and two small parsers, a fuzzer reaches nothing
  the host tests do not, and the strict digest parser is `sha256_digest`'s.
- Two entry names stand provisional: `PROGENITOR` and `PROGRAM_MEASUREMENTS`. Their bytes are on
  the wire, so a rename moves every writer and reader together.
- `Refusal` keeps its name and its tuple variants. Both depart from the shared error convention;
  the naming round owns the decision, and a later change to either breaks a caller that matches the
  variants.
- `VerifyError::Unmeasured` does not say whether a name is absent, repeated or on a damaged line.
  A caller that needs the cause reads the lines with `manifest_entries`. That iterator ends a name
  at the first space only, so a tab inside a name gives an entry there and a refusal in the lookup.
- A manifest line with a misspelled name reads as a line for another program, so nothing reports
  it. When the intended program has no other line, the lookup refuses it; when it has one good
  line, that line decides.

## Minimum Rust version

Rust 1.88. To check the floor on the host and the three bare-metal targets:

```sh
rustup toolchain install 1.88
rustup target add --toolchain 1.88 aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf x86_64-unknown-none
cargo +1.88 build
cargo +1.88 test
cargo +1.88 build --lib --target aarch64-unknown-none-softfloat
cargo +1.88 build --lib --target riscv64imac-unknown-none-elf
cargo +1.88 build --lib --target x86_64-unknown-none
```

## License

Licensed under either of MIT (LICENSE-MIT) or Apache-2.0 (LICENSE-APACHE), at your option.
