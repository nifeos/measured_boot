//! Measured boot: the measurement manifest, the boot verdict and the loader's digest words.
//!
//! A build measures the programs it packs into a boot archive, a file of named programs the loader
//! places in memory, and records their digests beside it. Each named program is an archive entry.
//! The kernel enters one entry as the boot program, called the progenitor, and the table that lists
//! the SHA-256 of every entry but itself is the measurement table. A loader carries two digests
//! down the command line as words (`key=value` tokens): the progenitor's, under the key
//! [`loader_digests::PROGENITOR_KEY`], and the measurement table's, under the key
//! [`loader_digests::BASE_KEY`] (the base word). The part of both keys before the period names the
//! operating system project that owns the crate.
//!
//! The kernel hashes the bytes it is about to enter itself and compares the result with the
//! loader's word and with the trust root compiled into it. [`Measurement`] is one line of the
//! trust root: the name of a program and the SHA-256 its bytes must hash to. [`verify`],
//! [`verify_digest`] and [`verify_in_manifest`] answer whether given bytes are the ones the trust
//! root names, and [`verdict`] adds the ELF (Executable and Linkable Format) parse to produce the
//! single decision a loader makes before it jumps.
//!
//! [`loader_digests`] is the wire form for the two digests a loader passes down the command line,
//! so the writer and the reader share one grammar.
//!
//! The SHA-256 hash and the digest-text codec live in `sha256_digest`, pinned by this crate's
//! manifest, and this crate re-exports their names so a caller writes one import. The ELF parse
//! lives in `static_elf`, which this crate depends on but does not re-export; the documentation of
//! `Verdict::elf` names the dependency a caller needs.
//!
//! A name marked provisional in this documentation may still change; a name marked ratified is
//! settled.
//!
//! Name: ratified 2026-08-01 (UTC). Refused `measure` (a verb, and generic enough to name almost
//! anything). "Measured boot" is the standard term for boot-time hashing, so the name brings the
//! recognition a reader arrives with.

#![no_std]
#![forbid(unsafe_code)]

// The crate is `no_std` because a kernel links it. Its tests run on the host and want `Vec` and
// `String` to build tampered inputs, so the test build pulls `std` back in explicitly.
#[cfg(test)]
extern crate std;

// The README's examples are doctests, so a reader can run every one of them.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;

// The hash and the digest-text codec live in `sha256_digest`; the names below are re-exported so
// a caller writes one import for both crates.
pub use sha256_digest::{
    DIGEST_BYTES, DIGEST_TEXT_BYTES, Digest, DigestTextError, SHA256_LABEL, Sha256, digest_text,
    hex, parse_digest, sha256,
};

/// One entry of a trust root: "the program called `name` must hash to `digest`."
///
/// A build reads the archive it just packed and writes one entry per program, so the check means
/// "this boot enters exactly this program" with no key management.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measurement {
    /// The archive entry name this digest was measured for (`"progenitor"`, `"report_builder"`).
    pub name: &'static str,
    /// The expected SHA-256 of the program's bytes.
    pub digest: Digest,
}

/// Why a program was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The trust root has no single digest for a program by this name: no entry, more than one,
    /// or, in a manifest, a damaged line. So the program cannot be vouched for. This is a refusal,
    /// not a pass: an empty or stale trust root must fail closed, or the whole check evaporates the
    /// first time someone builds without the step that fills it in.
    Unmeasured,
    /// The bytes hashed to something other than what the trust root says they must.
    Mismatch,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::Unmeasured => "the trust root has no single digest for this program",
            Self::Mismatch => "the bytes do not hash to the digest the trust root names",
        };
        f.write_str(message)
    }
}

impl core::error::Error for VerifyError {}

/// The digest the trust root demands for `name`, or `None` when it does not name it exactly once.
///
/// A repeated name has no digest, even when both entries agree: two entries for one program mean
/// that the build wrote the table wrongly, and nothing says which entry is right.
pub fn expected(root: &[Measurement], name: &str) -> Option<Digest> {
    let mut entries = root.iter().filter(|m| m.name == name);
    let entry = entries.next()?;
    if entries.next().is_some() {
        return None;
    }
    Some(entry.digest)
}

/// Check an already-computed digest against the trust root.
///
/// Split out from [`verify`] so a caller can hash a region in pieces, or check a digest that
/// arrived by another route. A plain `==`, because the expected value is public and there is no
/// secret for a timing side channel to leak.
///
/// # Errors
///
/// - [`VerifyError::Unmeasured`] when the trust root does not name `name` exactly once.
/// - [`VerifyError::Mismatch`] when the digest differs from the one the trust root names.
pub fn verify_digest(root: &[Measurement], name: &str, digest: &Digest) -> Result<(), VerifyError> {
    match expected(root, name) {
        None => Err(VerifyError::Unmeasured),
        Some(want) if want == *digest => Ok(()),
        Some(_) => Err(VerifyError::Mismatch),
    }
}

/// Hash `bytes` and check them against the trust root's entry for `name`.
///
/// # Errors
///
/// - [`VerifyError::Unmeasured`] when the trust root does not name `name` exactly once.
/// - [`VerifyError::Mismatch`] when the bytes hash to another digest.
///
/// # Examples
///
/// Verification is a lookup by name and a comparison, and the two ways it can fail are distinct
/// on purpose: a program nobody measured is a different problem from one that changed.
///
/// ```
/// use measured_boot::{Measurement, sha256, verify, VerifyError};
///
/// let root = [Measurement { name: "progenitor", digest: sha256(b"the real progenitor") }];
///
/// assert!(verify(&root, "progenitor", b"the real progenitor").is_ok());
/// assert_eq!(verify(&root, "progenitor", b"a tampered progenitor"), Err(VerifyError::Mismatch));
///
/// // A name the trust root says nothing about is a REFUSAL, not a pass. An empty or stale root
/// // must fail closed, or the check evaporates the first time someone skips the build step that
/// // fills it in.
/// assert_eq!(verify(&root, "stowaway", b"anything"), Err(VerifyError::Unmeasured));
/// assert_eq!(verify(&[], "progenitor", b"the real progenitor"), Err(VerifyError::Unmeasured));
/// ```
pub fn verify(root: &[Measurement], name: &str, bytes: &[u8]) -> Result<(), VerifyError> {
    verify_digest(root, name, &sha256(bytes))
}

/// The archive entry that carries the measurement table the progenitor reads. The progenitor is
/// in the archive it would measure, so its table is an archive entry the trust root names,
/// vouched for as the progenitor is.
///
/// The entry name is provisional, and it fits the archive's 32-byte limit on entry names. Two
/// programs agree on this string, so this paragraph is its record.
pub const PROGRAM_MEASUREMENTS: &str = "program_measurements";

/// The archive entry the kernel enters as the boot program, whose digest a loader hands over in
/// [`loader_digests`]. Writers of the command line and its reader all name it, so it lives here.
/// Like [`PROGRAM_MEASUREMENTS`], a string two programs agree on, provisional, and this paragraph
/// is its record.
///
/// Name: provisional.
pub const PROGENITOR: &str = "progenitor";

/// A manifest line [`manifest_entries`] could not read, and why.
///
/// Name: provisional.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BadLine<'a> {
    /// The line itself, trimmed, so a caller can name it.
    pub line: &'a str,
    /// What was wrong with its digest.
    pub why: DigestTextError,
}

impl core::fmt::Display for BadLine<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "manifest line {:?} carries no readable digest",
            self.line
        )
    }
}

impl core::error::Error for BadLine<'_> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.why)
    }
}

/// The lines of a manifest that carry an entry, trimmed: every line but the blank ones and the `#`
/// comments.
fn manifest_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The name and the digest that one line of [`manifest_lines`] carries.
fn manifest_entry(line: &str) -> Result<(&str, Digest), BadLine<'_>> {
    let bad = |why| BadLine { line, why };
    let (name, digest) = line.split_once(' ').ok_or(bad(DigestTextError::Missing))?;
    let digest = parse_digest(digest.trim()).map_err(bad)?;
    Ok((name, digest))
}

/// The measurement manifest format, one entry per line: a name, one or more spaces, and the
/// digest's text form ([`digest_text`]); blank lines and `#` comments are skipped. Yields borrowed
/// names and never allocates.
///
/// # Errors
///
/// Each `Err` is a [`BadLine`] naming the text that did not parse, with the cause in its
/// [`source`](core::error::Error::source). This iterator judges each line alone, so a name can come
/// back twice. [`expected_in_manifest`] is the lookup that refuses a name with a damaged line or a
/// second one, and a caller that skips errors here and compares names itself does not get that
/// refusal.
///
/// # Examples
///
/// ```
/// use measured_boot::{manifest_entries, DigestTextError};
///
/// let text = "# a comment\n\
///             console sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
///             \n\
///             old e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
///             oops not-a-digest\n";
/// let mut it = manifest_entries(text);
/// assert_eq!(it.next().unwrap().unwrap().0, "console");
/// let old = it.next().unwrap().unwrap_err();
/// assert_eq!(old.why, DigestTextError::Unlabeled);
/// assert_eq!(it.next().unwrap().unwrap_err().line, "oops not-a-digest");
/// assert!(it.next().is_none());
/// ```
pub fn manifest_entries(text: &str) -> impl Iterator<Item = Result<(&str, Digest), BadLine<'_>>> {
    manifest_lines(text).map(manifest_entry)
}

/// The digest a manifest demands for `name`, or `None` when `name` does not have exactly one line
/// or that line is damaged. The runtime counterpart of [`expected`]: the same question, asked of
/// text read at boot rather than of a compiled-in table.
///
/// The name of a line is its text up to the first white space, whether or not the rest parses. So
/// a damaged line refuses its name even beside a good line, and two lines refuse it even when they
/// agree. A line whose name is lost or misspelled counts for the word it starts with and refuses no
/// other name, because nothing tells it from another program's line. A name with white space in it
/// has no digest.
///
/// # Examples
///
/// ```
/// use measured_boot::{digest_text, expected_in_manifest, sha256};
///
/// let digest = sha256(b"the program");
/// let text = digest_text(&digest);
/// let good = std::format!("service {}\n", std::str::from_utf8(&text).unwrap());
/// assert_eq!(expected_in_manifest(&good, "service"), Some(digest));
///
/// // A damaged line for the same name, or a second line, leaves the name with no digest.
/// assert_eq!(expected_in_manifest(&std::format!("service sha256:typo\n{good}"), "service"), None);
/// assert_eq!(expected_in_manifest(&std::format!("{good}{good}"), "service"), None);
/// ```
pub fn expected_in_manifest(text: &str, name: &str) -> Option<Digest> {
    let mut lines =
        manifest_lines(text).filter(|line| line.split_whitespace().next() == Some(name));
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let (entry, digest) = manifest_entry(line).ok()?;
    (entry == name).then_some(digest)
}

/// Hash `bytes` and check them against a manifest's entry for `name`.
///
/// The lookup happens before the hash, so a name the table does not mention is a refusal that
/// costs nothing to reach.
///
/// # Errors
///
/// The verdicts are [`verify`]'s: [`VerifyError::Unmeasured`] when [`expected_in_manifest`] has no
/// digest for `name`, so a table that failed to generate vouches for nothing, and
/// [`VerifyError::Mismatch`] when the bytes hash to another digest.
pub fn verify_in_manifest(text: &str, name: &str, bytes: &[u8]) -> Result<(), VerifyError> {
    match expected_in_manifest(text, name) {
        None => Err(VerifyError::Unmeasured),
        Some(want) if want == sha256(bytes) => Ok(()),
        Some(_) => Err(VerifyError::Mismatch),
    }
}

/// What a loader found when it asked an archive for a program, after the table had its say.
///
/// A verdict has four cases, and `elf` and `unvouched` carry them as follows:
///
/// - loadable: the table vouched for the bytes and they are an ELF, so `elf` is `Some` and
///   `unvouched` is `false`;
/// - refused: the archive had the entry and the table would not vouch for it, so `elf` is `None`
///   and `unvouched` is `true` (a security event the boot reports);
/// - absent: the archive had no entry (`bytes` was `None`), so `elf` is `None` and `unvouched` is
///   `false` (a build left it out);
/// - vouched but not an ELF: the table vouched for the bytes and the ELF parse refused them, so
///   `elf` is `None` and `unvouched` is `false` (a build defect). This case and the absent case
///   hold the same two field values, and only the `bytes` argument the caller passed to [`verdict`]
///   tells them apart.
///
/// `Default` is the absence, derived on purpose: it is fail-safe, and it lets a mutation test reach
/// [`verdict`].
#[derive(Default)]
pub struct Verdict<'a> {
    /// The parsed image, if and only if the table vouched for the bytes and they are an ELF. The
    /// type is `static_elf::Elf`, from the `static_elf` crate, which this crate depends on but does
    /// not re-export: a caller that names the type adds `static_elf` to its own manifest at the
    /// version this crate requires.
    pub elf: Option<static_elf::Elf<'a>>,
    /// The archive had this entry and the table would not vouch for it.
    pub unvouched: bool,
}

/// Decide whether a program may be loaded: measure `bytes` against `table` under `name`, and hand
/// back the parsed image or a refusal. `bytes` is `None` when the archive lacks the entry (the
/// caller's `fs.read(name)`), which is not a refusal. `Unmeasured` and `Mismatch` both refuse. A
/// vouched program that is not an ELF reports `unvouched: false` with no image: a build defect.
///
/// `verdict` and [`Verdict`] are provisional names, and they sit beside [`verify`] and
/// [`verify_in_manifest`].
///
/// # Examples
///
/// ```
/// use measured_boot::{sha256, digest_text, verdict};
///
/// let program = b"the real program";
/// let d = digest_text(&sha256(program));
/// let table = std::format!("service {}\n", std::str::from_utf8(&d).unwrap());
///
/// // Substituted bytes: the archive had it, and the table would not vouch for it.
/// let v = verdict(&table, "service", Some(b"a tampered program"));
/// assert!(v.unvouched);
/// assert!(v.elf.is_none());
///
/// // A name the table never mentions is the same refusal, not a pass.
/// let v = verdict(&table, "stowaway", Some(&b"anything"[..]));
/// assert!(v.unvouched);
///
/// // Absent from the archive is a DIFFERENT answer: nothing was substituted.
/// let v = verdict(&table, "service", None);
/// assert!(!v.unvouched);
/// assert!(v.elf.is_none());
/// ```
pub fn verdict<'a>(table: &str, name: &str, bytes: Option<&'a [u8]>) -> Verdict<'a> {
    let Some(bytes) = bytes else {
        return Verdict {
            elf: None,
            unvouched: false,
        };
    };
    if verify_in_manifest(table, name, bytes).is_err() {
        return Verdict {
            elf: None,
            unvouched: true,
        };
    }
    Verdict {
        elf: static_elf::Elf::parse(bytes).ok(),
        unvouched: false,
    }
}

#[doc = include_str!("loader_digests.md")]
/// Name: provisional. Considered a crate of its own (one more name for 80 lines that only reuse
/// this crate's digest text) and `boot_slot`, a crate of the owning project that holds the words of
/// its boot-time chooser but not digests.
pub mod loader_digests {
    use super::{DIGEST_TEXT_BYTES, Digest, DigestTextError, digest_text, parse_digest};

    /// The progenitor's word's key, `=` included.
    ///
    /// Name: provisional.
    pub const PROGENITOR_KEY: &str = "nife.progenitor="; // wire literal

    /// The table's word's key, `=` included.
    ///
    /// Name: provisional.
    pub const BASE_KEY: &str = "nife.base="; // wire literal

    /// The length of both words and the one space between them: what [`encode`] writes, and what a
    /// loader adds to the command line it already writes.
    ///
    /// Name: provisional.
    pub const MAXIMUM_BYTES: usize =
        PROGENITOR_KEY.len() + DIGEST_TEXT_BYTES + 1 + BASE_KEY.len() + DIGEST_TEXT_BYTES;

    /// The two facts, decoded.
    ///
    /// Name: provisional.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct LoaderDigests {
        /// The SHA-256 of the archive's progenitor entry.
        pub progenitor: Digest,
        /// The SHA-256 of the archive's [`super::PROGRAM_MEASUREMENTS`] entry.
        pub base: Digest,
    }

    /// Which of the two words a [`Refusal`] is about.
    ///
    /// Name: provisional.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Word {
        /// The [`PROGENITOR_KEY`] word.
        Progenitor,
        /// The [`BASE_KEY`] word.
        Base,
    }

    impl Word {
        /// The word's key without its `=`, for a diagnostic.
        ///
        /// Name: provisional.
        #[must_use]
        pub fn key(self) -> &'static str {
            let key = match self {
                Word::Progenitor => PROGENITOR_KEY,
                Word::Base => BASE_KEY,
            };
            &key[..key.len() - 1]
        }
    }

    /// Why a command line does not carry the two digests. Every one halts the boot: the kernel has
    /// no second source for either fact.
    ///
    /// Name: provisional.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Refusal {
        /// No word with this key: a loader that does not write it, or a boot with no line at all.
        Missing(Word),
        /// The key appears twice. Refused rather than taking either, since two values for one fact
        /// mean the line was assembled by two writers and only one of them is the loader.
        Repeated(Word),
        /// The value after the key is not a digest's text form.
        Malformed(Word, DigestTextError),
    }

    impl core::fmt::Display for Refusal {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Missing(word) => write!(f, "the command line has no {} word", word.key()),
                Self::Repeated(word) => {
                    write!(f, "the command line repeats the {} word", word.key())
                }
                Self::Malformed(word, _) => {
                    write!(f, "the {} word carries no digest", word.key())
                }
            }
        }
    }

    impl core::error::Error for Refusal {
        fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
            match self {
                Self::Malformed(_, why) => Some(why),
                Self::Missing(_) | Self::Repeated(_) => None,
            }
        }
    }

    /// Write both words into `out`, progenitor first, returning [`MAXIMUM_BYTES`], or **0 when
    /// `out` is shorter**. Zero rather than a panic because the caller may be a loader with no
    /// console left, and a line without the words is a boot the reader refuses by name.
    ///
    /// Name: provisional.
    #[must_use]
    pub fn encode(digests: &LoaderDigests, out: &mut [u8]) -> usize {
        if out.len() < MAXIMUM_BYTES {
            return 0;
        }
        let mut n = 0;
        for piece in [
            PROGENITOR_KEY.as_bytes(),
            &digest_text(&digests.progenitor),
            b" ",
            BASE_KEY.as_bytes(),
            &digest_text(&digests.base),
        ] {
            out[n..n + piece.len()].copy_from_slice(piece);
            n += piece.len();
        }
        n
    }

    /// Read both words out of a whole command line. Other words are ignored, in any order; each
    /// key must appear exactly once and carry a digest in [`parse_digest`]'s grammar.
    ///
    /// # Errors
    ///
    /// - [`Refusal::Missing`] when a key does not appear.
    /// - [`Refusal::Repeated`] when a key appears more than once.
    /// - [`Refusal::Malformed`] when the value after a key is not a digest's text form.
    ///
    /// Name: provisional.
    pub fn parse(cmdline: &str) -> Result<LoaderDigests, Refusal> {
        Ok(LoaderDigests {
            progenitor: one(cmdline, Word::Progenitor)?,
            base: one(cmdline, Word::Base)?,
        })
    }

    /// The one value of `word` on `cmdline`.
    fn one(cmdline: &str, word: Word) -> Result<Digest, Refusal> {
        let key = match word {
            Word::Progenitor => PROGENITOR_KEY,
            Word::Base => BASE_KEY,
        };
        let mut values = cmdline
            .split_ascii_whitespace()
            .filter_map(|w| w.strip_prefix(key));
        let value = values.next().ok_or(Refusal::Missing(word))?;
        if values.next().is_some() {
            return Err(Refusal::Repeated(word));
        }
        parse_digest(value).map_err(|why| Refusal::Malformed(word, why))
    }

    #[cfg(test)]
    mod tests {
        use std::format;
        use std::string::{String, ToString};

        use super::super::{DigestTextError, sha256};
        use super::*;

        fn sample() -> LoaderDigests {
            LoaderDigests {
                progenitor: sha256(b"progenitor"),
                base: sha256(b"program_measurements"),
            }
        }

        fn words(d: &LoaderDigests) -> String {
            let mut out = [0u8; MAXIMUM_BYTES];
            let n = encode(d, &mut out);
            assert_eq!(n, MAXIMUM_BYTES);
            String::from(core::str::from_utf8(&out[..n]).unwrap())
        }

        /// **What a loader writes is what the reader reads**, alone and among the other words every
        /// loader writes, in either position.
        #[test]
        fn the_kernel_reads_back_what_a_loader_writes() {
            let d = sample();
            let w = words(&d);
            assert_eq!(parse(&w), Ok(d));
            let screen = "screen=0x80000000,800,600,3200,bgrx";
            assert_eq!(parse(&format!("{screen} {w} boot-slot=0")), Ok(d));
            assert_eq!(parse(&format!("{w} boot-medium=nvme")), Ok(d));
            // Swapped, the two digests are read by key and not by position.
            let (progenitor, base) = w.split_once(' ').unwrap();
            assert_eq!(parse(&format!("{base} {progenitor}")), Ok(d));
        }

        /// The two keys are wire bytes that a loader and a kernel built apart must agree on, so the
        /// literals below are the test: a value derived from the constants would let a typo in a
        /// constant pass the whole suite.
        #[test]
        fn the_two_keys_are_the_wire_bytes() {
            assert_eq!(PROGENITOR_KEY, "nife.progenitor="); // wire literal
            assert_eq!(BASE_KEY, "nife.base="); // wire literal
        }

        /// The words carry the key and then the digest text, and nothing else.
        #[test]
        fn the_words_are_keyed_digest_text() {
            let d = sample();
            let w = words(&d);
            let p = digest_text(&d.progenitor);
            let b = digest_text(&d.base);
            let want = format!(
                "{PROGENITOR_KEY}{} {BASE_KEY}{}",
                core::str::from_utf8(&p).unwrap(),
                core::str::from_utf8(&b).unwrap()
            );
            assert_eq!(w, want);
        }

        #[test]
        fn a_short_buffer_writes_nothing() {
            let mut out = [0u8; MAXIMUM_BYTES - 1];
            assert_eq!(encode(&sample(), &mut out), 0);
            assert!(out.iter().all(|&b| b == 0));
        }

        /// **Every way a line can lack a fact is a refusal that names it.**
        #[test]
        fn each_missing_repeated_or_malformed_word_is_refused_by_name() {
            let d = sample();
            let w = words(&d);
            let (progenitor, base) = w.split_once(' ').unwrap();

            assert_eq!(parse(""), Err(Refusal::Missing(Word::Progenitor)));
            assert_eq!(parse(base), Err(Refusal::Missing(Word::Progenitor)));
            assert_eq!(parse(progenitor), Err(Refusal::Missing(Word::Base)));
            assert_eq!(
                parse(&format!("{w} {base}")),
                Err(Refusal::Repeated(Word::Base))
            );
            assert_eq!(
                parse(&format!("{progenitor} {w}")),
                Err(Refusal::Repeated(Word::Progenitor))
            );
            assert_eq!(
                parse(&format!("{progenitor} {BASE_KEY}")),
                Err(Refusal::Malformed(Word::Base, DigestTextError::Missing))
            );
            let bare = &base[BASE_KEY.len() + "sha256:".len()..];
            assert_eq!(
                parse(&format!("{PROGENITOR_KEY}{bare} {base}")),
                Err(Refusal::Malformed(
                    Word::Progenitor,
                    DigestTextError::Unlabeled
                ))
            );
            assert_eq!(
                parse(&format!("{progenitor} {BASE_KEY}sha256:abc")),
                Err(Refusal::Malformed(Word::Base, DigestTextError::WrongLength))
            );
            let not_hex = "g".repeat(64);
            assert_eq!(
                parse(&format!("{progenitor} {BASE_KEY}sha256:{not_hex}")),
                Err(Refusal::Malformed(Word::Base, DigestTextError::NotHex))
            );
        }

        /// A key that merely starts the same way is a different word, and a key is case-exact.
        #[test]
        fn only_the_exact_keys_count() {
            let d = sample();
            let w = words(&d);
            let (progenitor, base) = w.split_once(' ').unwrap();
            let stem = &PROGENITOR_KEY[..PROGENITOR_KEY.len() - 1];
            let base_word = &BASE_KEY[..BASE_KEY.len() - 1];
            let lookalike = base.replacen(BASE_KEY, &format!("{base_word}_old="), 1);
            assert_eq!(
                parse(&format!("{progenitor} {lookalike}")),
                Err(Refusal::Missing(Word::Base))
            );
            let shouting = base.replacen(BASE_KEY, &BASE_KEY.to_uppercase(), 1);
            assert_eq!(
                parse(&format!("{progenitor} {shouting}")),
                Err(Refusal::Missing(Word::Base))
            );
            assert_eq!(Word::Progenitor.key(), stem);
            assert_eq!(Word::Base.key(), base_word);
        }

        /// Every refusal names its word in lower case with no closing period, and the malformed one
        /// leaves its cause out of the message and returns it from `source`.
        #[test]
        fn a_refusal_names_its_word_and_keeps_its_cause_in_source() {
            use core::error::Error;

            let progenitor = Word::Progenitor.key();
            let base = Word::Base.key();

            assert_eq!(
                Refusal::Missing(Word::Progenitor).to_string(),
                format!("the command line has no {progenitor} word")
            );
            assert_eq!(
                Refusal::Repeated(Word::Base).to_string(),
                format!("the command line repeats the {base} word")
            );
            let malformed = Refusal::Malformed(Word::Base, DigestTextError::NotHex);
            assert_eq!(
                malformed.to_string(),
                format!("the {base} word carries no digest")
            );
            assert!(
                !malformed.to_string().contains("hexadecimal"),
                "the wrapped cause stays out of the message"
            );
            assert_eq!(
                malformed.source().map(ToString::to_string),
                Some(DigestTextError::NotHex.to_string())
            );
            assert!(Refusal::Missing(Word::Base).source().is_none());
            assert!(Refusal::Repeated(Word::Base).source().is_none());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;

    /// The three verdicts the boot path can get, including the one that matters most: a trust root
    /// that names no digest for the program is a **refusal**. A build that skips the measurement
    /// step must not boot an unmeasured progenitor.
    #[test]
    fn verification_accepts_the_measured_bytes_and_refuses_everything_else() {
        let root = [Measurement {
            name: "progenitor",
            digest: sha256(b"the real progenitor"),
        }];
        assert_eq!(verify(&root, "progenitor", b"the real progenitor"), Ok(()));
        assert_eq!(
            verify(&root, "progenitor", b"the real progenitor!"),
            Err(VerifyError::Mismatch)
        );
        assert_eq!(
            verify(&root, "hello", b"the real progenitor"),
            Err(VerifyError::Unmeasured)
        );
        assert_eq!(
            verify(&[], "progenitor", b"the real progenitor"),
            Err(VerifyError::Unmeasured)
        );
    }

    /// The manifest is the second link of the chain: the kernel vouches for this text, and the
    /// program it names decides what to load from it. So the same three verdicts have to hold when
    /// the trust root is *text read at boot* rather than a table compiled into an image, and the
    /// `Unmeasured` one has to hold hardest: a table that failed to generate, or one whose line for
    /// a program is malformed, must refuse that program rather than wave it through.
    #[test]
    fn a_manifest_gives_the_same_three_verdicts_a_compiled_in_trust_root_does() {
        let console = b"the real console".as_slice();
        let hexed = digest_text(&sha256(console));
        let hexed = core::str::from_utf8(&hexed).unwrap();
        let bare = &hexed[SHA256_LABEL.len() + 1..];
        let text = std::format!(
            "# generated by the build\nconsole {hexed}\nbroken deadbeef\nunlabeled {bare}\n"
        );

        assert_eq!(verify_in_manifest(&text, "console", console), Ok(()));
        assert_eq!(
            verify_in_manifest(&text, "console", b"a tampered console"),
            Err(VerifyError::Mismatch)
        );
        assert_eq!(
            verify_in_manifest(&text, "service", console),
            Err(VerifyError::Unmeasured),
            "a name the table does not mention is a refusal"
        );
        assert_eq!(
            verify_in_manifest(&text, "broken", b"deadbeef"),
            Err(VerifyError::Unmeasured),
            "a malformed line must refuse its program, not vouch for it"
        );
        assert_eq!(
            verify_in_manifest(&text, "unlabeled", console),
            Err(VerifyError::Unmeasured),
            "a digest from before the label existed vouches for nothing"
        );
        assert_eq!(
            verify_in_manifest("", "console", console),
            Err(VerifyError::Unmeasured),
            "an empty table vouches for nothing"
        );
    }

    /// A minimal, genuinely parseable ELF64 for the machine these tests run on.
    ///
    /// Hand-rolled because no dependency exports a builder for a minimal ELF. One `PT_LOAD`
    /// segment, readable and executable, with the entry point inside it, which is the least
    /// `static_elf::Elf::parse` accepts. `static_elf::NATIVE_MACHINE` exists for exactly this: a
    /// forged header has to write *some* machine number and the native one is what gets past the
    /// machine check.
    fn tiny_elf() -> Vec<u8> {
        const EHDR: usize = 64;
        const PHDR: usize = 56;
        let entry: u64 = 0x40_0000;
        let code = [0xaau8; 16];

        let mut out = vec![0u8; EHDR + PHDR];
        out[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1; // EV_CURRENT
        out[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        out[18..20].copy_from_slice(&static_elf::NATIVE_MACHINE.to_le_bytes());
        out[24..32].copy_from_slice(&entry.to_le_bytes());
        out[32..40].copy_from_slice(&(EHDR as u64).to_le_bytes()); // e_phoff
        out[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes());
        out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        let ph = &mut out[EHDR..EHDR + PHDR];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        ph[4..8].copy_from_slice(&(static_elf::READABLE | static_elf::EXECUTABLE).to_le_bytes());
        ph[8..16].copy_from_slice(&((EHDR + PHDR) as u64).to_le_bytes()); // p_offset
        ph[16..24].copy_from_slice(&entry.to_le_bytes()); // p_vaddr
        ph[24..32].copy_from_slice(&entry.to_le_bytes()); // p_paddr
        ph[32..40].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
        ph[40..48].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz

        out.extend_from_slice(&code);
        out
    }

    /// A one-line table vouching for `name`'s real bytes.
    fn table_for(name: &str, bytes: &[u8]) -> std::string::String {
        let d = digest_text(&sha256(bytes));
        std::format!("{name} {}\n", core::str::from_utf8(&d).unwrap())
    }

    /// **The test the refusing branch exists for.** A boot that happens to hold the right table
    /// exercises the accept path and never this one, so nothing else in the tree takes the
    /// refusing branch of the load-or-refuse decision.
    ///
    /// Falsified by hand before it was committed: changing `unvouched: true` to `false` in
    /// [`verdict`]'s refusal arm turns this red, and turns nothing else in the tree red.
    #[test]
    fn substituted_bytes_are_refused_and_reported_as_unvouched() {
        let real = tiny_elf();
        let table = table_for("service", &real);

        let mut tampered = real.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;

        let v = verdict(&table, "service", Some(&tampered));
        assert!(
            v.unvouched,
            "a substituted program must be reported unvouched"
        );
        assert!(
            v.elf.is_none(),
            "a refused program must not come back as a loadable image"
        );

        // The other refusal, and it is the one an empty or stale table produces for everything: the
        // table says nothing about this name. `Unmeasured` and `Mismatch` are one answer here.
        let v = verdict(&table, "stowaway", Some(&real));
        assert!(v.unvouched);
        assert!(v.elf.is_none());

        let v = verdict("", "service", Some(&real));
        assert!(v.unvouched, "an empty table vouches for nothing");
    }

    /// Absent and refused are different answers, and the difference is the whole reason [`Verdict`]
    /// has two fields instead of being an `Option`. A build that did not pack a program is not a
    /// security event; a program whose bytes were substituted is.
    #[test]
    fn an_absent_program_is_not_an_unvouched_one() {
        let real = tiny_elf();
        let table = table_for("service", &real);

        let v = verdict(&table, "service", None);
        assert!(
            !v.unvouched,
            "an entry the archive does not have was not substituted, and must not be announced as if it were"
        );
        assert!(v.elf.is_none());

        // And a name the table would refuse is *still* not unvouched when the archive lacks it:
        // there are no bytes to measure, so the table is never consulted.
        let v = verdict("", "absent", None);
        assert!(!v.unvouched);
    }

    /// The accept path, and the third `elf: None` case, which is neither of the other two. Bytes the
    /// table vouches for that are not an ELF report `unvouched: false`: the measurement did its job
    /// and the packaging did not, and calling that a refusal would put a security word on a build
    /// defect.
    #[test]
    fn a_vouched_program_parses_and_vouched_junk_is_not_called_unvouched() {
        let real = tiny_elf();
        let table = table_for("service", &real);

        let v = verdict(&table, "service", Some(&real));
        assert!(!v.unvouched);
        assert!(v.elf.is_some(), "vouched, well-formed bytes must load");

        let junk = b"not an elf at all";
        let table = table_for("service", junk);
        let v = verdict(&table, "service", Some(junk));
        assert!(
            !v.unvouched,
            "vouched-for junk is a build defect, not a substitution"
        );
        assert!(v.elf.is_none());
    }

    /// The format has exactly one definition, and the build reads it through this iterator too. A
    /// `#` comment, a blank line and trailing space all appear in files people edit or diff, so
    /// they are skipped rather than reported; anything else that does not parse is
    /// reported with the line, because the build turns that into a hard error.
    #[test]
    fn manifest_parsing_skips_comments_and_reports_the_line_it_could_not_read() {
        let d = digest_text(&sha256(b"x"));
        let d = core::str::from_utf8(&d).unwrap();
        let text = std::format!("# header\n\n  wc {d}  \nno-space-here\nshort ab\n");
        let got: Vec<Result<(&str, Digest), BadLine>> = manifest_entries(&text).collect();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].unwrap().0, "wc");
        let missing = BadLine {
            line: "no-space-here",
            why: DigestTextError::Missing,
        };
        assert_eq!(got[1].unwrap_err(), missing);
        let short = BadLine {
            line: "short ab",
            why: DigestTextError::Unlabeled,
        };
        assert_eq!(got[2].unwrap_err(), short);
        assert_eq!(expected_in_manifest(&text, "wc"), Some(sha256(b"x")));
    }

    /// A damaged line for a name refuses that name even beside a good line, in either order, and
    /// refuses no other name.
    #[test]
    fn a_damaged_line_refuses_its_name_beside_a_good_line() {
        let good = table_for("p", b"stale");
        let other = table_for("q", b"q");
        let d = digest_text(&sha256(b"stale"));
        let d = core::str::from_utf8(&d).unwrap();
        let damaged_lines = [
            std::string::String::from("p sha256:typo"),
            std::string::String::from("p"),
            std::string::String::from("p deadbeef"),
            std::format!("p\t{d}"),
            std::format!("p extra {d}"),
        ];
        for damaged in &damaged_lines {
            for text in [
                std::format!("{damaged}\n{good}{other}"),
                std::format!("{good}{damaged}\n{other}"),
            ] {
                assert_eq!(
                    verify_in_manifest(&text, "p", b"stale"),
                    Err(VerifyError::Unmeasured),
                    "{text:?}"
                );
                assert_eq!(expected_in_manifest(&text, "p"), None, "{text:?}");
                assert_eq!(verify_in_manifest(&text, "q", b"q"), Ok(()), "{text:?}");
            }
        }
    }

    /// A name with two entries has no digest, whether or not the entries agree, in a manifest and
    /// in a compiled-in table alike.
    #[test]
    fn a_repeated_name_is_refused_in_a_manifest_and_in_a_compiled_in_table() {
        let line_0 = table_for("p", b"first");
        let line_1 = table_for("p", b"second");
        let text = std::format!("{line_0}{line_1}");
        assert_eq!(
            verify_in_manifest(&text, "p", b"first"),
            Err(VerifyError::Unmeasured)
        );
        assert_eq!(
            verify_in_manifest(&text, "p", b"second"),
            Err(VerifyError::Unmeasured)
        );
        let text = std::format!("{line_0}{line_0}");
        assert_eq!(
            verify_in_manifest(&text, "p", b"first"),
            Err(VerifyError::Unmeasured)
        );

        let elf = tiny_elf();
        let line = table_for("service", &elf);
        let table = std::format!("{line}{line}");
        let v = verdict(&table, "service", Some(&elf));
        assert!(v.unvouched);
        assert!(v.elf.is_none());

        let p = Measurement {
            name: "p",
            digest: sha256(b"first"),
        };
        let p_again = Measurement {
            name: "p",
            digest: sha256(b"second"),
        };
        let q = Measurement {
            name: "q",
            digest: sha256(b"q"),
        };
        let root = [p, p_again, q];
        assert_eq!(expected(&root, "p"), None);
        assert_eq!(verify(&root, "p", b"first"), Err(VerifyError::Unmeasured));
        assert_eq!(verify(&root, "p", b"second"), Err(VerifyError::Unmeasured));
        assert_eq!(verify(&root, "q", b"q"), Ok(()));

        let root = [p, p];
        assert_eq!(expected(&root, "p"), None);
        assert_eq!(verify(&root, "p", b"first"), Err(VerifyError::Unmeasured));
    }

    /// A line that lost its name counts for the word it starts with, and a comment counts for
    /// nothing.
    #[test]
    fn a_line_without_its_name_refuses_no_other_name() {
        let d = digest_text(&sha256(b"q"));
        let d = core::str::from_utf8(&d).unwrap();
        let good = table_for("p", b"p");
        let text = std::format!("{d}\n{good}");
        assert_eq!(verify_in_manifest(&text, "p", b"p"), Ok(()));
        assert_eq!(
            verify_in_manifest(&text, "q", b"q"),
            Err(VerifyError::Unmeasured)
        );
        assert_eq!(expected_in_manifest(&text, d), None);

        let text = std::format!("#p sha256:typo\n{good}");
        assert_eq!(verify_in_manifest(&text, "p", b"p"), Ok(()));
    }

    /// White space ends the name of a line, so a name with white space in it has no digest.
    #[test]
    fn white_space_ends_a_name() {
        let text = table_for("my program", b"p");
        for name in ["my", "my program"] {
            assert_eq!(expected_in_manifest(&text, name), None, "{name:?}");
            assert_eq!(
                verify_in_manifest(&text, name, b"p"),
                Err(VerifyError::Unmeasured),
                "{name:?}"
            );
        }

        let tabbed = table_for("p\tx", b"p");
        for name in ["p", "p\tx"] {
            assert_eq!(expected_in_manifest(&tabbed, name), None, "{name:?}");
            assert_eq!(
                verify_in_manifest(&tabbed, name, b"p"),
                Err(VerifyError::Unmeasured),
                "{name:?}"
            );
        }
        let text = std::format!("{tabbed}{}", table_for("p", b"p"));
        assert_eq!(expected_in_manifest(&text, "p"), None);
        assert_eq!(
            verify_in_manifest(&text, "p", b"p"),
            Err(VerifyError::Unmeasured)
        );
    }

    /// The two errors the crate returns say what happened in lower case with no closing period,
    /// and the one that wraps a cause returns it from `source` and leaves it out of the message.
    #[test]
    fn each_error_displays_itself_and_keeps_its_cause_in_source() {
        use core::error::Error;
        use std::string::ToString;

        assert_eq!(
            VerifyError::Unmeasured.to_string(),
            "the trust root has no single digest for this program"
        );
        assert_eq!(
            VerifyError::Mismatch.to_string(),
            "the bytes do not hash to the digest the trust root names"
        );
        assert!(VerifyError::Mismatch.source().is_none());

        let bad = BadLine {
            line: "oops",
            why: DigestTextError::NotHex,
        };
        assert_eq!(
            bad.to_string(),
            std::format!("manifest line {:?} carries no readable digest", "oops")
        );
        assert_eq!(
            bad.source().map(ToString::to_string),
            Some(DigestTextError::NotHex.to_string())
        );
    }
}
