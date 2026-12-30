# Boundless patches

Base: imap-codec 2.0.0-alpha.10 (imap-types 2.0.0-alpha.8), upstream
`a09fd5e4b2b79d29ccfbbe8ca66c85c0f538fff7`.

Boundless is an IMAP client. It drives imap-next (the XiiTang fork, pinned to
this revision) over its own transport. Boundless `src/protocols/imap/capabilities.rs`
owns command admission, capability aliases, ENABLE state and incoming UTF-8
checks; this fork owns syntax, encoding and framing. Each patch below says why
Boundless needs it and which tests keep it. Unless another command is named, fork tests
run with `cargo test -p imap-types -p imap-codec --all-features`; Boundless
tests live under its `protocols::imap` and `protocols::smtp` modules.

The imap-codec 2.0.0-alpha.10 and imap-types 2.0.0-alpha.8 release sources
provide UTF-8 quoted string validation. The retained extensions use the release
encoder interface.

## Kept patches

Short fork hashes below are historical references to earlier patch revisions.

### Security-layer handoff (e900627)

`Fragmentizer::take_unparsed_after_message` hands the bytes after a completely
decoded message to a newly installed layer (SASL security layer, COMPRESS) and
refuses while a message is partial. Without it, bytes the server sent after the
tagged OK would be parsed as plaintext IMAP. Fork test:
`handoff_requires_a_complete_message_and_retains_next_layer_bytes`. Boundless:
`independent_zlib_compression_boundary_refusal_invalid_data_and_cancel`.

### IMAP4rev2 syntax (8d8f83c)

Boundless IMAP output reads ESEARCH ALL as an ordered sequence set.
Its non-UID form admits wildcard endpoints, which cannot fit an atom.
Both forms use the strict SequenceSet parser to reject leading zeros before
projection. See `rejects_invalid_sets_bounds_options_and_utf8`.
See `esearch_all_preserves_wildcard_endpoints` and Boundless
`esearch_all_preserves_sequence_spelling`.

RFC 9051 commands and responses Boundless sends and reads: ESEARCH and
SEARCHRES (`$` is never expanded locally), LIST-EXTENDED selection and RETURN
options, 63-bit sizes and partial offsets, UTF-8 response text and empty
response text. BODY and BODYSTRUCTURE retain the GLOBAL or RFC822 subtype
through recursive decoding and encoding so output.rs can report the media type
and nested message. The upstream rev1 grammar recognizes only RFC822.
Fork regression: `nested_message_subtypes_roundtrip`. Boundless `src/protocols/imap/{input,command,output,download}.rs`
uses these types and wide fields; `capabilities.rs` inspects encoded fragments
and `session.rs` sends ENABLE using the retained wire types. Upstream at the
base lacks these syntax additions. Fork tests:
`rev2_commands_survive_every_fragment_boundary_and_roundtrip`,
`rev2_responses_preserve_extensions_and_wide_sizes`,
`rejects_invalid_sets_bounds_options_and_utf8`,
`test_parse_empty_rev2_response_text`.

### Wide fetch offsets in every feature set (a09ca7b)

8d8f83c encodes 63-bit partial offsets for every build, so the `NonZeroU64`
encoder must not be gated on `ext_condstore_qresync`. Boundless
`src/protocols/imap/{input,command,download}.rs` uses these wide fields. Evidence:
`cargo check -p imap-codec --no-default-features` compiles.

### Complete response boundaries and unambiguous RETURN options (part of 25c307a)

`Fragmentizer::complete_if_decodable` ends a message whose line merely ends in
literal-like text (`* OK text {123}`) when it already decodes completely, so the
next response is not swallowed as a literal; imap-next calls it on every
announced literal. ESEARCH and LIST RETURN refuse a standard option name used as
an extension, and body extensions carry 63-bit numbers. Fork test: the RETURN
cases in `rejects_invalid_sets_bounds_options_and_utf8`. imap-next test:
`text_ending_in_literal_syntax_does_not_consume_the_next_response`.

### CONDSTORE and QRESYNC bounds (28ceb94)

MODSEQ parsing retains RFC 7162's positive or zero-allowed 63-bit bounds where
the grammar requires each; response encoding retains `MODSEQ (<value>)`, as
upstream does. Boundless `src/protocols/imap/{input,command,output}.rs` sends
and reads these values. Fork test: `modseq_uses_rfc7162_positive_63_bit_range`.
QRESYNC enablement, ordering and range cardinality admission now live solely in
Boundless `capabilities.rs`, covered by
`qresync_is_enabled_explicitly_and_match_data_is_checked_without_expanding_ranges`
and `qresync_requires_enabled_and_preserves_server_deltas`.

### URLAUTH (2afb8ed, with later response astring handling)
RFC 5092 §11 allows slash as the first mailbox character after the authority
separator. Keep its spelling for IMAP URLAUTH and SMTP BURL. See
`commands_and_literals_round_trip` and Boundless `urlauth_keeps_leading_slashes`.


Upstream's 2.0.0-alpha.10 codec and 2.0.0-alpha.8 types have no URLAUTH
extension. Keep RFC 4467 GENURLAUTH, URLFETCH, RESETKEY and URLMECH, and
validated RFC 5092 message URLs for Boundless's IMAP command reader and
SMTP BURL. Response URLs preserve the peer's astring spelling. Bare URLFETCH
responses keep the original message bytes and distinguish NIL from an empty
literal. Removing the additional syntax leaves unexpected replies with the
existing imap-next malformed-message mapping. See [URLAUTH.md](URLAUTH.md)
for retained codec tests and Boundless's IMAP URLAUTH and SMTP BURL peer tests.

### BINARY response origin (2026-11-01)

A server answers a partial `BINARY[<section>]<<partial>>` fetch with the
origin, `* 1 FETCH (BINARY[1]<0> ~{5}\r\nhello)`, as it does for BODY:
Dovecot 2.4.5 sends exactly this (`src/imap/imap-fetch-body.c`,
`get_body_name`), and RFC 3516 section 4.2 and RFC 9051 section 7.5.2 describe
the result as `BINARY[<section-binary>]<<number>>`, although their ABNF leaves
the origin out. Upstream follows the ABNF, so the whole response fails to
decode and Boundless's connection ends (Boundless #432).
`MessageDataItem::Binary` gains `origin: Option<u64>`; `msg_att_static`
parses an optional `<number63>` after the section, and the encoder writes it,
both exactly as for `BodyExt`. Fork test:
`fetch::tests::binary_response_keeps_its_partial_origin`. Boundless:
`each_operation_answers_the_server_data_it_asked_for` (two sequential partial
BINARY FETCH requests, the first reply omitting the origin and the second
returning the requested `<2>`) and the independent Dovecot test's partial
`binary_sections`.

### Status lines and lists that servers send outside the grammar (2026-12-25)

Boundless follows mature clients for replies whose meaning is clear and whose
extent is known. Upstream refuses the forms below, so one of them ends the
Boundless connection (Boundless #3399). All are changes of the parser only.

- `* BYE`, and `OK`, `NO` or `BAD` with or without a tag, may end the line
  without a text. The text is then empty. iCloud sends `* BYE` and `a2 OK`;
  Fastmail, mail.ru and NetEase send `* BYE`. The greeting and any other bytes
  after the word stay refused.
- `CAPABILITY` accepts several spaces between names, as Umail (global-mail.cn)
  sends them.
- `PERMANENTFLAGS` accepts one space before the first flag, `( \*)`. The code
  was already kept as unknown text, so SELECT lost the flags.

go-imap v2 accepts all three. Fork tests:
`a_status_without_a_text_is_read_outside_the_greeting`,
`capabilities_after_a_double_space_are_read`,
`permanent_flags_may_start_with_a_space`. Boundless reads them in
`src/protocols/imap/{session,output}.rs`.

### Body structures and names that servers send outside the grammar (2026-12-25)

One such message or folder ended the Boundless connection on every fetch or
list that covered it (Boundless #3400). MailKit accepts each form and names the
server; mail.ru is also upstream issue 700. What the server left out stays
absent, so that Boundless does not report a value nobody sent.

| Form | Server | Result |
| --- | --- | --- |
| `("ALTERNATIVE" ("BOUNDARY" "x") NIL NIL)`, `("ALTERNATIVE")` | Gmail, Yandex, QQ Mail | `Multi` with no `bodies` |
| `(NIL "alternative" ...)` | Dovecot | `Multi` with no `bodies` |
| `()` as the body of a message part | Domino | `body_structure: None` |
| two spaces after the subtype of a single part | Domino, in the FETCH response quoted in the opening post of MailKit issue 944: `"plain"  ("charset"`, `"delivery-status"  NIL`, `"rfc822"  NIL` | as one space |
| `(NIL NIL NIL NIL NIL "7BIT" 563 ...)` | Microsoft 365 | `SpecificFields::Untyped` |
| `"inline"` for `("inline" NIL)` in a single part | Exchange | a disposition without parameters |
| `(NIL NIL)` as the disposition | Exchange | no disposition |
| `("boundary" NIL)` | mail.ru | a parameter whose value is NIL |
| a TAB in an unquoted LIST or LSUB name | Exchange | the whole name |

- `bodies` is a `Vec`, a message's `body_structure` is an `Option` and a
  parameter value is an `NString`. The encoder writes `NIL`, `()`, `NIL NIL`
  and `NIL` for the absent parts, and the decoder reads those back.
- A multipart without parts is read only up to its location. Further extensions
  are arbitrary strings and numbers, which would also match a single part that
  lacks its type or subtype. Such a part stays refused.
- `"inline"`, in any case, is the only bare string taken for a disposition.
- The nesting limit is unchanged.
- Upstream's `quirk_body_fld_param_value_nil` turned a NIL value into an empty
  string. It is removed, because the value is now kept as NIL.

Fork tests: `a_multipart_without_parts_is_read_in_each_spelling`,
`a_part_without_a_type_keeps_its_other_fields`,
`a_message_without_a_body_keeps_its_envelope`,
`exchange_dispositions_are_read_only_where_it_sends_them`,
`a_parameter_value_of_nil_is_not_an_empty_string`,
`structures_without_a_standard_form_encode_to_one_that_reads_back`,
`an_unquoted_list_name_keeps_its_tabs`. Boundless
`src/protocols/imap/output.rs` projects these types.

These two entries extend what the parser accepts and correct no upstream
defect. Reassess them at each upstream release: drop a form that the release
reads with the same result.

## Upstream changes not taken

The MODSEQ parenthesis encoding is already identical to upstream ad06aac38;
retain that encoding and the required syntax/bounds changes. Command capability
and QRESYNC admission now belong only to Boundless. Do not revert the
multi-purpose local commit. STATUS SIZE is independently
implemented; adopting the upstream feature/type split is not a maintenance-only
replacement. WITHIN remains outside this patch set.

## Removed (2026-10-10)

Boundless holds every response and APPEND literal whole within its size limit,
so the streaming response decoder with its literal references and 63-bit
literal lengths (5a5e505), streamed APPEND encoding (from 25c307a) and response
URL literal provenance (from 2b684e3) are gone.

## Fixed certificate verification in the 0.103 test graph (#312)

Update the root workspace lockfile's rustls-webpki 0.103.8 to 0.103.16, the
smallest fixed patch for RUSTSEC-2026-0382. This rejects distrusted emSign
intermediate public keys in that TLS graph without changing codec code,
generated protocol definitions or public types. Regression coverage:
`cargo test -p imap-codec -p imap-types --all-features --locked`, plus
Boundless's IMAP and SMTP tests in its complete library suite.

## Retired capability owner (Boundless #43)

Remove `imap-codec/src/client_capabilities.rs` and its public export: the
`ClientCapabilities`/`Version` types, advertised/enabled/pending-ENABLE state,
aliases, command and response validators, and private helpers. This retires
the capability part of 8d8f83c and its extensions in a09ca7b, 28ceb94, ff43ee0,
2afb8ed and 175211e. Boundless already checks every command rule with typed
refusals; two validators could disagree and the second produced only Strings.
Boundless `src/protocols/imap/capabilities.rs` now owns the sole command
checkpoint, the transferred state/aliases and incoming UTF-8 check. Its
`command.rs`, `download.rs`, `session.rs` and serial worker in `mod.rs` use
that owner. Preserve existing ENABLE correlation and STARTTLS reset behavior.

Move the three owner tests to Boundless's capability module, preserving their
boundary cases and typed refusal facts. Upstream has no equivalent
capability-state module.
The streamed APPEND validator/encoder was already removed by dfa77e9 and stays
removed. No cancellation, timeout, close or retry path changes here.

Regression coverage: the fork all-features tests and minimal-feature wide
encoding check above; Boundless's transferred capability tests, capability
admission, rev2/ENABLE, STARTTLS reset, incoming response encoding, download
and URLAUTH tests under `protocols::imap`, plus SMTP BURL tests.

## Empty quota resources (Boundless #2387)

RFC 2087 section 5.1 and RFC 9208 erratum 8846 allow no limits.
Use Vec in the response and its constructor. test_kat_inverse_response_data_quota
checks empty and populated replies in both directions. Boundless IMAP command
keeps the raw GETQUOTA reply and completion instead of closing on a parse error.
Malformed entries still fail. No timeout, cancellation, retry or close policy
changes. As for the receive patches below, upstream prohibits AI contributions.
Recheck at each upgrade and retire each patch when released upstream.

## UTF-8 hierarchy delimiters (Boundless #2388)

Our rev2 integration needs RFC 9051 QUOTED-CHAR beyond upstream rev1.
LIST, extended LIST, LSUB and NAMESPACE share one scalar reader. Keep
the delimiter in QuotedChar and encode all its bytes. test_quoted_char
covers two through four octets and invalid UTF-8. Boundless IMAP listed
uses the scalar directly, generic commands keep the raw response.
ASCII escapes and malformed delimiters retain the old handling. Only a
valid delimiter ceases to cause rejection and connection retirement.
No changes to cancellation, timeout, close or retry policy.

## Missing body fields (Boundless #3234)

When lossy quirks are disabled, preserve Dovecot -1 and maddy NIL as
absent octet count and encoding in BODY and BODYSTRUCTURE. Round-trip
their markers. Boundless output::body_structure omits those optional
fields rather than inventing an empty encoding or zero. See
missing_fields_are_not_empty_or_zero and test_number_quirk. Other invalid
numbers still fail. Only the two observed forms cease to abort the fetch.
Cancellation, timeout, close and retry policies are unchanged.

## Opaque message literals (Boundless #3218)

A mailbox export must carry a stored NUL without losing the remaining
messages. Reuse literal framing for BODY sections, RFC822 variants and
ordinary BINARY literals, accepting every octet only in those data slots.
test_literal checks length, truncation and strict ordinary literals.
Boundless IMAP fetch and download consume these as bytes. No relaxation
for command construction, metadata or literal8. Only content NUL ceases
to abort the response. Cancellation, timeout, retry and close are unchanged.

## Quoted header bytes (Boundless #3468, header portion)

Mail indexers fetching ENVELOPE and attachment names need the same
header octets whether quoted or literal. After normal decoding fails,
read quoted envelope fields except address routes, descriptions and
parameter values as bytes
using the same escape and framing rules. Store these in the existing
literal representation for Boundless IMAP output's byte-preserving fields.
header_bytes checks escaping, NUL, CR and invalid escapes.
quoted_name_bytes_do_not_relax_the_route checks that addr-adl keeps the
upstream nstring parser and its rejection of invalid quoted UTF-8. Boundless
does not project the route. No fallback for
status, commands or identifiers in command syntax. Only these header bytes
cease to retire a connection. Timeout, cancellation, retry and close stay
unchanged.

## Response recursion guards (Boundless #3173, #3467)

Forwarded multipart messages and branching discussions exceed upstream's
eight steps. Budget twelve steps for BODY and BODYSTRUCTURE (ten containers
and a leaf), and 32 lists for THREAD. Keep body extension and rev2 component
guards at eight and sixteen. Expose the exhausted maximum through Decoder
for imap-next and Boundless IMAP Wire's local body_parse_depth failure.
The connection still ends at the guard. No partial tree, retry, cancellation,
timeout or close change. Syntax failures remain distinct. See
response_depth_survives_static_conversion and test_body_rec_message for
parsing, conversion and drop at and beyond the boundaries.

## Brackets in response text (Boundless #2393)

Upstream reads an empty code from "[] done" and rejects "[pending".
Boundless IMAP exposes the former with missing text and loses the
connection on the latter. Try a full code prefix first, including an
atom for extensions, then keep plain text. bracket_text checks both
cases, incomplete input and the continuation path. The decoder resolves
ambiguity before constructing received continuations. Outgoing constructors
remain strict. No change to timeout, cancellation, close or retry.
Upstream excludes AI contributions. Recheck at each upgrade and retire
when a release handles these prefixes.

## Non-UTF-8 status text (Boundless #3468)

Upstream rejects high bytes and our UTF-8 extension still rejects legacy
encodings. A localized final NO can therefore end the connection as a
parse failure. Keep a display string and, only for invalid UTF-8, the
original bytes through static conversion and wire encoding. Boundless
IMAP needs both on structured replies. Serde keeps its display string.
received_text_bytes checks replacement, genuine Unicode, framing and
strict construction. No change to timeout, cancellation, close or retry.
Upstream excludes AI contributions. Recheck at each upgrade and retire
when a release preserves the original text.

## Full multipart generator (Boundless #3694)

Our childless multipart patch b8293c6 removed the upstream generator's
one-child minimum. A generated childless multipart with extensions after
location then broke response_to_bytes_and_back. Stop only that shape at
location, retaining the decoder's distinction from incomplete single parts.
No production decoder or Boundless driver behavior changes. Retire with
the childless multipart patch or an equivalent upstream generator.

Run only_childless_multiparts_stop_at_location with imap-types feature
arbitrary and without arbitrary_simplified. The latter generates only
leaves. generated_multipart_location_boundary checks both wire forms
and the rejected form in imap-codec.

### Recover one complete FETCH item

Bind the response name and exact encoded value in MessageDataItem::Other when
the typed alternatives fail or stop inside a value. Preserve typed items inside
a single extra pair of parentheses. Boundless uses fetch_section to match
the section and origin. The response encoder writes the preserved item back.
Upstream rejects the whole reply. Keep the depth failure and literal handoff,
and reject ambiguous boundaries. See fetch::recovery::one_item_at_a_time.
Fragmentizer::refused_literal distinguishes an overflowing length from grammar
failure for imap-next without changing successful status parsing or fragment
consumption. See imap-next runtime_io. Retire when upstream exposes equivalent
bounded recovery and exact item bytes.

### Gmail IMAP commands

Upstream rejects Gmail search keys, FETCH selectors and label STORE.
Boundless uses these for explicit commands, gmraw and opt-in fetches.
Parse exactly one argument for each key inside the original search depth.
Use an unsigned 64-bit decimal for Gmail IDs. A label is a system name
or a mailbox string. ResponseCodec::gmail_labels interprets a complete
Other value for the caller, which retains the bytes on failure. The
ordinary flag and send paths, including literal waits, stay unchanged.
See command::gmail::gmail_commands_consume_only_their_arguments.
Retire when upstream has equivalent Gmail syntax and lossless values.
