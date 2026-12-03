# URLAUTH extension

The `ext_urlauth` feature implements RFC 4467 GENURLAUTH, URLFETCH,
RESETKEY, URLMECH and RFC 5092 absolute message URLs. Capability admission
belongs to Boundless `src/protocols/imap/capabilities.rs`.
URL wrappers validate percent escapes, IMAP userinfo (which has no password
slot), message identifiers, sections, ranges, expiration syntax, access scopes,
mechanisms and tokens. They preserve original octets for URLAUTH signing.
Serde cannot bypass validation. URLFETCH NIL and empty literals remain distinct.

`ImapMessageUrl::matches_trusted_server` compares BURL trusted authorities,
including the default IMAP port. It does not authorize a network connection.
Expiration, authorization identity, mailbox ownership and token validity remain
server decisions.

Validation: `cargo test -p imap-types -p imap-codec --all-features`.

GENURLAUTH and URLFETCH response URLs decode as the astrings the server sent
(`UrlResponse`), atom, quoted or literal, and encode back unchanged. A client
relays these URLs rather than interpreting them, so a server URL the validator
refuses does not make the whole response undecodable; it is validated when
supplied in a command. Regression: `response_urls_decode_without_url_validation`.

Boundless capability-admission regressions live in its `protocols::imap`
`urlauth` tests.
