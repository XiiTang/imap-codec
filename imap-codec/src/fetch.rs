use core::num::NonZeroU32;

use abnf_core::streaming::sp;
use imap_types::{
    core::{AString, NString8, Vec1},
    fetch::{MessageDataItem, MessageDataItemName, Part, PartSpecifier, Section},
};
use nom::{
    branch::alt,
    bytes::streaming::{tag, tag_no_case},
    character::streaming::char,
    combinator::{map, opt, value},
    multi::separated_list1,
    sequence::{delimited, preceded, tuple},
};

#[cfg(feature = "ext_condstore_qresync")]
use crate::extensions::condstore_qresync::mod_sequence_value;
use crate::{
    body::body,
    core::{astring, message_data, nz_number},
    datetime::date_time,
    decode::IMAPResult,
    envelope::envelope,
    extensions::binary::{literal8, partial, section_binary},
    flag::flag_fetch,
};

/// ```abnf
/// fetch-att = "ENVELOPE" /
///             "FLAGS" /
///             "INTERNALDATE" /
///             "RFC822" [".HEADER" / ".SIZE" / ".TEXT"] /
///             "BODY" ["STRUCTURE"] /
///             "UID" /
///             "BODY"      section ["<" number "." nz-number ">"] /
///             "BODY.PEEK" section ["<" number "." nz-number ">"] /
///             "BINARY"      section-binary [partial] / ; RFC 3516
///             "BINARY.PEEK" section-binary [partial] / ; RFC 3516
///             "BINARY.SIZE" section-binary           / ; RFC 3516
///             "MODSEQ"                                 ; RFC 7162
/// ```
pub(crate) fn fetch_att(input: &[u8]) -> IMAPResult<&[u8], MessageDataItemName> {
    alt((
        value(
            MessageDataItemName::GmailLabels,
            tag_no_case(b"X-GM-LABELS"),
        ),
        value(
            MessageDataItemName::GmailMessageId,
            tag_no_case(b"X-GM-MSGID"),
        ),
        value(
            MessageDataItemName::GmailThreadId,
            tag_no_case(b"X-GM-THRID"),
        ),
        value(MessageDataItemName::Envelope, tag_no_case(b"ENVELOPE")),
        value(MessageDataItemName::Flags, tag_no_case(b"FLAGS")),
        value(
            MessageDataItemName::InternalDate,
            tag_no_case(b"INTERNALDATE"),
        ),
        value(
            MessageDataItemName::BodyStructure,
            tag_no_case(b"BODYSTRUCTURE"),
        ),
        map(
            tuple((
                tag_no_case(b"BODY.PEEK"),
                section,
                opt(delimited(
                    tag(b"<"),
                    tuple((
                        crate::extensions::rev2::number63,
                        tag(b"."),
                        crate::extensions::rev2::nz_number63,
                    )),
                    tag(b">"),
                )),
            )),
            |(_, section, byterange)| MessageDataItemName::BodyExt {
                section,
                partial: byterange.map(|(start, _, end)| (start, end)),
                peek: true,
            },
        ),
        map(
            tuple((
                tag_no_case(b"BODY"),
                section,
                opt(delimited(
                    tag(b"<"),
                    tuple((
                        crate::extensions::rev2::number63,
                        tag(b"."),
                        crate::extensions::rev2::nz_number63,
                    )),
                    tag(b">"),
                )),
            )),
            |(_, section, byterange)| MessageDataItemName::BodyExt {
                section,
                partial: byterange.map(|(start, _, end)| (start, end)),
                peek: false,
            },
        ),
        map(
            tuple((tag_no_case("BINARY.PEEK"), section_binary, opt(partial))),
            |(_, section, partial)| MessageDataItemName::Binary {
                section,
                partial,
                peek: true,
            },
        ),
        map(
            tuple((tag_no_case("BINARY"), section_binary, opt(partial))),
            |(_, section, partial)| MessageDataItemName::Binary {
                section,
                partial,
                peek: false,
            },
        ),
        map(
            preceded(tag_no_case("BINARY.SIZE"), section_binary),
            |section| MessageDataItemName::BinarySize { section },
        ),
        value(MessageDataItemName::Body, tag_no_case(b"BODY")),
        value(MessageDataItemName::Uid, tag_no_case(b"UID")),
        value(
            MessageDataItemName::Rfc822Header,
            tag_no_case(b"RFC822.HEADER"),
        ),
        value(MessageDataItemName::Rfc822Size, tag_no_case(b"RFC822.SIZE")),
        value(MessageDataItemName::Rfc822Text, tag_no_case(b"RFC822.TEXT")),
        value(MessageDataItemName::Rfc822, tag_no_case(b"RFC822")),
        #[cfg(feature = "ext_condstore_qresync")]
        value(MessageDataItemName::ModSeq, tag_no_case(b"MODSEQ")),
    ))(input)
}

/// ```abnf
/// msg-att = "("
///           (msg-att-dynamic / msg-att-static) *(SP (msg-att-dynamic / msg-att-static))
///           ")"
/// ```
pub(crate) fn msg_att(input: &[u8]) -> IMAPResult<&[u8], Vec1<MessageDataItem>> {
    delimited(
        tag(b"("),
        map(
            separated_list1(sp, alt((item, delimited(char('('), item, char(')'))))),
            Vec1::unvalidated,
        ),
        tag(b")"),
    )(input)
}

// Try the typed grammar first. A valid prefix (e.g. 12 in 12x) is not
// a complete value. Depth and incomplete literals must never be hidden.
fn item(input: &[u8]) -> IMAPResult<&[u8], MessageDataItem> {
    use crate::decode::{IMAPErrorKind, IMAPParseError};
    match alt((msg_att_dynamic, msg_att_static))(input) {
        Ok((rest, item)) if matches!(rest.first(), Some(b' ' | b')')) => return Ok((rest, item)),
        Err(
            error @ nom::Err::Failure(IMAPParseError {
                kind: IMAPErrorKind::ResponseDepth(_) | IMAPErrorKind::Literal { .. },
                ..
            }),
        ) => return Err(error),
        _ => {}
    }
    let (rest, name) = nom::combinator::map_res(
        nom::combinator::recognize(tuple((
            nom::bytes::streaming::take_while1(|c: u8| {
                c.is_ascii_graphic() && c != b'"' && !b"()[]{<\\".contains(&c)
            }),
            opt(tuple((
                section,
                opt(delimited(
                    char('<'),
                    crate::extensions::rev2::number63,
                    char('>'),
                )),
            ))),
        ))),
        core::str::from_utf8,
    )(input)?;
    let (rest, _) = nom::multi::many1_count(sp)(rest)?;
    let (rest, raw) = nom::sequence::terminated(
        |i| other_value(i, crate::body::BODY_DEPTH),
        nom::combinator::peek(nom::character::streaming::one_of(" )")),
    )(rest)?;
    Ok((
        rest,
        MessageDataItem::Other {
            name: name.into(),
            value: raw.to_vec(),
        },
    ))
}

impl crate::ResponseCodec {
    /// Parse a response section and origin without interpreting its value.
    pub fn fetch_section(name: &str) -> Option<(Option<Section<'_>>, Option<u64>)> {
        let start = name.find('[')?;
        let (rest, section) = section(&name.as_bytes()[start..]).ok()?;
        let origin = if rest.is_empty() {
            None
        } else {
            let (tail, n) =
                delimited(char('<'), crate::extensions::rev2::number63, char('>'))(rest).ok()?;
            if !tail.is_empty() {
                return None;
            }
            Some(n)
        };
        Some((section, origin))
    }
}

fn other_value(input: &[u8], depth: usize) -> IMAPResult<&[u8], &[u8]> {
    use crate::decode::{IMAPErrorKind, IMAPParseError};
    use nom::combinator::recognize;
    if depth == 0 {
        return Err(nom::Err::Failure(IMAPParseError {
            input,
            kind: IMAPErrorKind::ResponseDepth(crate::body::BODY_DEPTH),
        }));
    }
    if input.starts_with(b"~{") {
        return recognize(literal8)(input);
    }
    if input.starts_with(b"{") {
        return recognize(message_data)(input);
    }
    alt((
        recognize(delimited(
            char('('),
            nom::multi::separated_list0(sp, |i| other_value(i, depth - 1)),
            char(')'),
        )),
        recognize(preceded(opt(char('\\')), astring)),
    ))(input)
}

/// ```abnf
/// msg-att-dynamic = "FLAGS" SP "(" [flag-fetch *(SP flag-fetch)] ")"
/// ```
///
/// Note: MAY change for a message
///
/// From RFC 7162 (CONDSTORE/QRESYNC):
///
/// ```abnf
/// msg-att-dynamic =/ fetch-mod-resp
///
/// fetch-mod-resp = "MODSEQ" SP "(" permsg-modsequence ")"
/// ```
pub(crate) fn msg_att_dynamic(input: &[u8]) -> IMAPResult<&[u8], MessageDataItem> {
    let flags = map(
        preceded(
            tag_no_case(b"FLAGS "),
            delimited(char('('), opt(separated_list1(sp, flag_fetch)), char(')')),
        ),
        |flags| MessageDataItem::Flags(flags.unwrap_or_default()),
    );
    #[cfg(feature = "ext_condstore_qresync")]
    let modseq = map(
        preceded(
            tag_no_case("MODSEQ "),
            delimited(char('('), mod_sequence_value, char(')')),
        ),
        MessageDataItem::ModSeq,
    );

    #[cfg(feature = "ext_condstore_qresync")]
    let mut parser = alt((flags, modseq));

    #[cfg(not(feature = "ext_condstore_qresync"))]
    let mut parser = flags;

    let (remaining, item) = parser(input)?;

    Ok((remaining, item))
}

/// ```abnf
/// msg-att-static = "ENVELOPE" SP envelope /
///                  "INTERNALDATE" SP date-time /
///                  "RFC822" [".HEADER" / ".TEXT"] SP nstring /
///                  "RFC822.SIZE" SP number /
///                  "BODY" ["STRUCTURE"] SP body /
///                  "BODY" section ["<" number ">"] SP nstring /
///                  "UID" SP uniqueid /
///                  "BINARY" section-binary ["<" number ">"] SP (nstring / literal8) / ; RFC 3516
///                  "BINARY.SIZE" section-binary SP number            ; RFC 3516
/// ```
///
/// RFC 3516 and RFC 9051 leave the origin out of the ABNF, though their text
/// (`BINARY[<section-binary>]<<number>>`) and servers such as Dovecot send it
/// for a partial request, as for BODY.
///
/// Note: MUST NOT change for a message
pub(crate) fn msg_att_static(input: &[u8]) -> IMAPResult<&[u8], MessageDataItem> {
    alt((
        map(
            preceded(tag_no_case(b"ENVELOPE "), envelope),
            MessageDataItem::Envelope,
        ),
        map(
            preceded(tag_no_case(b"INTERNALDATE "), date_time),
            MessageDataItem::InternalDate,
        ),
        map(
            preceded(tag_no_case(b"RFC822.HEADER "), message_data),
            MessageDataItem::Rfc822Header,
        ),
        map(
            preceded(tag_no_case(b"RFC822.TEXT "), message_data),
            MessageDataItem::Rfc822Text,
        ),
        map(
            preceded(
                tag_no_case(b"RFC822.SIZE "),
                crate::extensions::rev2::number63,
            ),
            MessageDataItem::Rfc822Size,
        ),
        map(
            preceded(tag_no_case(b"RFC822 "), message_data),
            MessageDataItem::Rfc822,
        ),
        map(
            preceded(tag_no_case(b"BODYSTRUCTURE "), body(crate::body::BODY_DEPTH)),
            MessageDataItem::BodyStructure,
        ),
        map(
            preceded(tag_no_case(b"BODY "), body(crate::body::BODY_DEPTH)),
            MessageDataItem::Body,
        ),
        map(
            tuple((
                tag_no_case(b"BODY"),
                section,
                opt(delimited(
                    tag(b"<"),
                    crate::extensions::rev2::number63,
                    tag(b">"),
                )),
                sp,
                message_data,
            )),
            |(_, section, origin, _, data)| MessageDataItem::BodyExt {
                section,
                origin,
                data,
            },
        ),
        map(
            preceded(tag_no_case(b"UID "), uniqueid),
            MessageDataItem::Uid,
        ),
        map(
            tuple((
                tag_no_case(b"BINARY"),
                section_binary,
                opt(delimited(
                    tag(b"<"),
                    crate::extensions::rev2::number63,
                    tag(b">"),
                )),
                sp,
                alt((
                    map(message_data, NString8::NString),
                    map(literal8, NString8::Literal8),
                )),
            )),
            |(_, section, origin, _, value)| MessageDataItem::Binary {
                section,
                origin,
                value,
            },
        ),
        map(
            tuple((
                tag_no_case(b"BINARY.SIZE"),
                section_binary,
                sp,
                crate::extensions::rev2::number63,
            )),
            |(_, section, _, size)| MessageDataItem::BinarySize { section, size },
        ),
    ))(input)
}

#[inline]
/// `uniqueid = nz-number`
///
/// Note: Strictly ascending
pub(crate) fn uniqueid(input: &[u8]) -> IMAPResult<&[u8], NonZeroU32> {
    nz_number(input)
}

/// `section = "[" [section-spec] "]"`
pub(crate) fn section(input: &[u8]) -> IMAPResult<&[u8], Option<Section>> {
    delimited(tag(b"["), opt(section_spec), tag(b"]"))(input)
}

/// `section-spec = section-msgtext / (section-part ["." section-text])`
pub(crate) fn section_spec(input: &[u8]) -> IMAPResult<&[u8], Section> {
    alt((
        map(section_msgtext, |part_specifier| match part_specifier {
            PartSpecifier::PartNumber(_) => unreachable!(),
            PartSpecifier::Header => Section::Header(None),
            PartSpecifier::HeaderFields(fields) => Section::HeaderFields(None, fields),
            PartSpecifier::HeaderFieldsNot(fields) => Section::HeaderFieldsNot(None, fields),
            PartSpecifier::Text => Section::Text(None),
            PartSpecifier::Mime => unreachable!(),
        }),
        map(
            tuple((section_part, opt(tuple((tag(b"."), section_text))))),
            |(part_number, maybe_part_specifier)| {
                if let Some((_, part_specifier)) = maybe_part_specifier {
                    match part_specifier {
                        PartSpecifier::PartNumber(_) => unreachable!(),
                        PartSpecifier::Header => Section::Header(Some(Part(part_number))),
                        PartSpecifier::HeaderFields(fields) => {
                            Section::HeaderFields(Some(Part(part_number)), fields)
                        }
                        PartSpecifier::HeaderFieldsNot(fields) => {
                            Section::HeaderFieldsNot(Some(Part(part_number)), fields)
                        }
                        PartSpecifier::Text => Section::Text(Some(Part(part_number))),
                        PartSpecifier::Mime => Section::Mime(Part(part_number)),
                    }
                } else {
                    Section::Part(Part(part_number))
                }
            },
        ),
    ))(input)
}

/// `section-msgtext = "HEADER" / "HEADER.FIELDS" [".NOT"] SP header-list / "TEXT"`
///
/// Top-level or MESSAGE/RFC822 part
pub(crate) fn section_msgtext(input: &[u8]) -> IMAPResult<&[u8], PartSpecifier> {
    alt((
        map(
            tuple((tag_no_case(b"HEADER.FIELDS.NOT"), sp, header_list)),
            |(_, _, header_list)| PartSpecifier::HeaderFieldsNot(header_list),
        ),
        map(
            tuple((tag_no_case(b"HEADER.FIELDS"), sp, header_list)),
            |(_, _, header_list)| PartSpecifier::HeaderFields(header_list),
        ),
        value(PartSpecifier::Header, tag_no_case(b"HEADER")),
        value(PartSpecifier::Text, tag_no_case(b"TEXT")),
    ))(input)
}

#[inline]
/// `section-part = nz-number *("." nz-number)`
///
/// Body part nesting
pub(crate) fn section_part(input: &[u8]) -> IMAPResult<&[u8], Vec1<NonZeroU32>> {
    map(separated_list1(tag(b"."), nz_number), Vec1::unvalidated)(input)
}

/// `section-text = section-msgtext / "MIME"`
///
/// Text other than actual body part (headers, etc.)
pub(crate) fn section_text(input: &[u8]) -> IMAPResult<&[u8], PartSpecifier> {
    alt((
        section_msgtext,
        value(PartSpecifier::Mime, tag_no_case(b"MIME")),
    ))(input)
}

/// `header-list = "(" header-fld-name *(SP header-fld-name) ")"`
pub(crate) fn header_list(input: &[u8]) -> IMAPResult<&[u8], Vec1<AString>> {
    map(
        delimited(tag(b"("), separated_list1(sp, header_fld_name), tag(b")")),
        Vec1::unvalidated,
    )(input)
}

#[inline]
/// `header-fld-name = astring`
pub(crate) fn header_fld_name(input: &[u8]) -> IMAPResult<&[u8], AString> {
    astring(input)
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String, vec};

    use imap_types::{
        body::{BasicFields, Body, BodyStructure, SpecificFields},
        core::{IString, NString},
        datetime::DateTime,
        envelope::Envelope,
    };

    use super::*;
    use crate::testing::known_answer_test_encode;

    #[test]
    fn test_parse_body_structure_forwarded_twice() {
        // A message forwarded as an attachment twice, each time with a cover note.
        let text = r#"("TEXT" "PLAIN" NIL NIL NIL "7BIT" 1 1)"#;
        let html = r#"("TEXT" "HTML" NIL NIL NIL "7BIT" 1 1)"#;
        let pdf = r#"("APPLICATION" "PDF" NIL NIL NIL "BASE64" 1)"#;
        let envelope = "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)";
        let message = |body: String| {
            format!(r#"("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 1 {envelope} {body} 1)"#)
        };

        let original = format!(r#"(({text}{html} "ALTERNATIVE"){pdf} "MIXED")"#);
        let forwarded = format!(r#"({text}{} "MIXED")"#, message(original));
        let forwarded_twice = format!(r#"({text}{} "MIXED")"#, message(forwarded));

        let input = format!("BODYSTRUCTURE {forwarded_twice}|");
        assert!(msg_att_static(input.as_bytes()).is_ok());
    }

    #[test]
    fn test_encode_message_data_item_name() {
        let tests = [
            (MessageDataItemName::Body, b"BODY".as_ref()),
            (
                MessageDataItemName::BodyExt {
                    section: None,
                    partial: None,
                    peek: false,
                },
                b"BODY[]",
            ),
            (MessageDataItemName::BodyStructure, b"BODYSTRUCTURE"),
            (MessageDataItemName::Envelope, b"ENVELOPE"),
            (MessageDataItemName::Flags, b"FLAGS"),
            (MessageDataItemName::InternalDate, b"INTERNALDATE"),
            (MessageDataItemName::Rfc822, b"RFC822"),
            (MessageDataItemName::Rfc822Header, b"RFC822.HEADER"),
            (MessageDataItemName::Rfc822Size, b"RFC822.SIZE"),
            (MessageDataItemName::Rfc822Text, b"RFC822.TEXT"),
            (MessageDataItemName::Uid, b"UID"),
        ];

        for test in tests {
            known_answer_test_encode(test);
        }
    }

    /// Dovecot answers a partial BINARY fetch with the origin, as for BODY.
    #[test]
    fn binary_response_keeps_its_partial_origin() {
        use imap_types::{
            core::{LiteralMode, NString8, Vec1},
            extensions::binary::Literal8,
            response::{Data, Response},
        };

        use crate::testing::kat_inverse_response;

        let fetched = |origin, data: &'static [u8]| {
            Response::Data(Data::Fetch {
                seq: 1.try_into().unwrap(),
                items: Vec1::from(MessageDataItem::Binary {
                    section: vec![1.try_into().unwrap()],
                    origin,
                    value: NString8::Literal8(Literal8 {
                        data: data.into(),
                        mode: LiteralMode::Sync,
                    }),
                }),
            })
        };
        kat_inverse_response(&[
            (
                b"* 1 FETCH (BINARY[1]<0> ~{5}\r\nhello)\r\n".as_ref(),
                b"".as_ref(),
                fetched(Some(0), b"hello"),
            ),
            (
                b"* 1 FETCH (BINARY[1]<6> ~{6}\r\nbinary)\r\n".as_ref(),
                b"".as_ref(),
                fetched(Some(6), b"binary"),
            ),
            (
                b"* 1 FETCH (BINARY[1] ~{18}\r\nhello binary world)\r\n".as_ref(),
                b"".as_ref(),
                fetched(None, b"hello binary world"),
            ),
        ]);
        known_answer_test_encode((
            MessageDataItem::Binary {
                section: vec![1.try_into().unwrap()],
                origin: Some(0),
                value: NString8::NString(NString(None)),
            },
            b"BINARY[1]<0> NIL",
        ));
    }

    #[test]
    fn test_encode_message_data_item() {
        let tests = [
            (
                MessageDataItem::Body(BodyStructure::Single {
                    body: Body {
                        basic: BasicFields {
                            parameter_list: vec![],
                            id: NString(None),
                            description: NString(None),
                            content_transfer_encoding: Some(IString::try_from("base64").unwrap()),
                            size: Some(42),
                        },
                        specific: SpecificFields::Text {
                            subtype: IString::try_from("foo").unwrap(),
                            number_of_lines: 1337,
                        },
                    },
                    extension_data: None,
                }),
                b"BODY (\"TEXT\" \"foo\" NIL NIL NIL \"base64\" 42 1337)".as_ref(),
            ),
            (
                MessageDataItem::BodyExt {
                    section: None,
                    origin: None,
                    data: NString(None),
                },
                b"BODY[] NIL",
            ),
            (
                MessageDataItem::BodyExt {
                    section: None,
                    origin: Some(123),
                    data: NString(None),
                },
                b"BODY[]<123> NIL",
            ),
            (
                MessageDataItem::BodyStructure(BodyStructure::Single {
                    body: Body {
                        basic: BasicFields {
                            parameter_list: vec![],
                            id: NString(None),
                            description: NString(None),
                            content_transfer_encoding: Some(IString::try_from("base64").unwrap()),
                            size: Some(213),
                        },
                        specific: SpecificFields::Text {
                            subtype: IString::try_from("").unwrap(),
                            number_of_lines: 224,
                        },
                    },
                    extension_data: None,
                }),
                b"BODYSTRUCTURE (\"TEXT\" \"\" NIL NIL NIL \"base64\" 213 224)",
            ),
            (
                MessageDataItem::Envelope(Envelope {
                    date: NString(None),
                    subject: NString(None),
                    from: vec![],
                    sender: vec![],
                    reply_to: vec![],
                    to: vec![],
                    cc: vec![],
                    bcc: vec![],
                    in_reply_to: NString(None),
                    message_id: NString(None),
                }),
                b"ENVELOPE (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)",
            ),
            (MessageDataItem::Flags(vec![]), b"FLAGS ()"),
            (
                MessageDataItem::InternalDate(
                    DateTime::try_from(
                        chrono::DateTime::parse_from_rfc2822("Tue, 1 Jul 2003 10:52:37 +0200")
                            .unwrap(),
                    )
                    .unwrap(),
                ),
                b"INTERNALDATE \"01-Jul-2003 10:52:37 +0200\"",
            ),
            (MessageDataItem::Rfc822(NString(None)), b"RFC822 NIL"),
            (
                MessageDataItem::Rfc822Header(NString(None)),
                b"RFC822.HEADER NIL",
            ),
            (MessageDataItem::Rfc822Size(3456), b"RFC822.SIZE 3456"),
            (
                MessageDataItem::Rfc822Text(NString(None)),
                b"RFC822.TEXT NIL",
            ),
            (
                MessageDataItem::Uid(NonZeroU32::try_from(u32::MAX).unwrap()),
                b"UID 4294967295",
            ),
        ];

        for test in tests {
            known_answer_test_encode(test);
        }
    }

    #[test]
    fn test_encode_section() {
        let tests = [
            (
                Section::Part(Part(Vec1::from(NonZeroU32::try_from(1).unwrap()))),
                b"1".as_ref(),
            ),
            (Section::Header(None), b"HEADER"),
            (
                Section::Header(Some(Part(Vec1::from(NonZeroU32::try_from(1).unwrap())))),
                b"1.HEADER",
            ),
            (
                Section::HeaderFields(None, Vec1::from(AString::try_from("").unwrap())),
                b"HEADER.FIELDS (\"\")",
            ),
            (
                Section::HeaderFields(
                    Some(Part(Vec1::from(NonZeroU32::try_from(1).unwrap()))),
                    Vec1::from(AString::try_from("").unwrap()),
                ),
                b"1.HEADER.FIELDS (\"\")",
            ),
            (
                Section::HeaderFieldsNot(None, Vec1::from(AString::try_from("").unwrap())),
                b"HEADER.FIELDS.NOT (\"\")",
            ),
            (
                Section::HeaderFieldsNot(
                    Some(Part(Vec1::from(NonZeroU32::try_from(1).unwrap()))),
                    Vec1::from(AString::try_from("").unwrap()),
                ),
                b"1.HEADER.FIELDS.NOT (\"\")",
            ),
            (Section::Text(None), b"TEXT"),
            (
                Section::Text(Some(Part(Vec1::from(NonZeroU32::try_from(1).unwrap())))),
                b"1.TEXT",
            ),
            (
                Section::Mime(Part(Vec1::from(NonZeroU32::try_from(1).unwrap()))),
                b"1.MIME",
            ),
        ];

        for test in tests {
            known_answer_test_encode(test)
        }
    }
}

#[cfg(test)]
mod recovery {
    use super::*;
    use crate::{
        ResponseCodec,
        decode::{Decoder, ResponseDecodeError},
    };

    #[test]
    fn one_item_at_a_time() {
        for (name, raw) in [
            ("INTERNALDATE", "\"00-Jan-0000 00:00:00 +0000\""),
            ("MODSEQ", "(-1)"),
            ("FLAGS", "(\"Seen\")"),
            ("ENVELOPE", "(NIL NIL NIL NIL NIL NIL NIL NIL)"),
            ("ENVELOPE", "(NIL NIL NIL NIL NIL (NIL) NIL NIL NIL NIL)"),
            ("XAOL.SPAM.REASON", "(\\Seen (a \"b\\\"c\"))"),
            ("BodY[HEADER.FIELDS (DATE FROM)]<2>", "42"),
            ("X", "{4}\r\na)\r\n"),
            ("RFC822.SIZE", "42x"),
        ] {
            let input = alloc::format!("(UID 9 {name} {raw} FLAGS (NIL))\r\n");
            let (tail, items) = msg_att(input.as_bytes()).unwrap();
            assert_eq!(tail, b"\r\n");
            assert!(
                matches!(items.as_ref(), [MessageDataItem::Uid(_),MessageDataItem::Other{name:n,value:v},MessageDataItem::Flags(_)] if n == name && v == raw.as_bytes()),
                "{items:?}"
            );
        }
        let (_, items) =
            msg_att(b"((ENVELOPE (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)))\r\n").unwrap();
        assert!(matches!(items.as_ref(), [MessageDataItem::Envelope(_)]));
        assert!(msg_att(b"(X \"ab\"cd UID 1)\r\n").is_err());
        let deep = alloc::format!("* 1 FETCH (X {}x{})\r\n", "(".repeat(30), ")".repeat(30));
        assert!(matches!(
            ResponseCodec.decode(deep.as_bytes()),
            Err(ResponseDecodeError::DepthLimit { .. })
        ));
    }
}
