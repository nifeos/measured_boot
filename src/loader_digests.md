The two digests a boot loader hands the kernel, as two words on the command line. The first,
[`PROGENITOR_KEY`], names the boot program's SHA-256; the second, [`BASE_KEY`], names the SHA-256
of the archive's [`crate::PROGRAM_MEASUREMENTS`] table.

The build records both digests when it packs the archive, in a file beside it, and a loader copies
them rather than computing them. The kernel hashes the program's bytes itself and compares that
hash with the loader's first word and with the trust root compiled into it; it holds the table to
the second word the same way. A loader must not compute either digest from the archive it is about
to hand over: a substituted archive would then match its own digests, and the two words would vouch
for nothing.

A loader places the two words on the command line beside the other words it already writes, in
either order, and a reader takes them apart by key, never by position. Every writer calls [`encode`]
and every reader calls [`parse`], so the two sides share one grammar. Each word carries a digest in
the `sha256:<64 hexadecimal characters>` form of [`crate::digest_text`], under a key held in
[`PROGENITOR_KEY`] or [`BASE_KEY`].

`parse` refuses three kinds of line, and each refusal names the word it is about:

- a key that appears not at all ([`Refusal::Missing`]), which a writer that leaves the word out
  produces;
- a key that appears twice ([`Refusal::Repeated`]), since two values for one fact mean the line was
  assembled by two writers and only one of them is the loader;
- a value that is not a digest's text form ([`Refusal::Malformed`]).

# Examples

```
use measured_boot::loader_digests::{self, LoaderDigests, Refusal, Word};
use measured_boot::sha256;

let digests = LoaderDigests { progenitor: sha256(b"progenitor"), base: sha256(b"table") };
let mut out = [0u8; loader_digests::MAXIMUM_BYTES];
let n = loader_digests::encode(&digests, &mut out);
let words = core::str::from_utf8(&out[..n]).unwrap();
assert!(words.starts_with(loader_digests::PROGENITOR_KEY));

// Beside the other words a loader writes, in any order, which is what a reader takes apart.
let line = std::format!("boot-slot=1 {words} boot-medium=nvme");
assert_eq!(loader_digests::parse(&line), Ok(digests));

// A line without either word is a boot the reader refuses to enter.
assert_eq!(
    loader_digests::parse("boot-slot=1"),
    Err(Refusal::Missing(Word::Progenitor))
);
```

[`BASE_KEY`]: loader_digests::BASE_KEY
[`PROGENITOR_KEY`]: loader_digests::PROGENITOR_KEY
[`Refusal::Malformed`]: loader_digests::Refusal::Malformed
[`Refusal::Missing`]: loader_digests::Refusal::Missing
[`Refusal::Repeated`]: loader_digests::Refusal::Repeated
[`encode`]: loader_digests::encode
[`parse`]: loader_digests::parse
