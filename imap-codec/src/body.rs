use alloc::{boxed::Box, vec, vec::Vec};

use abnf_core::streaming::sp;
use imap_types::{
    body::{
        BasicFields, Body, BodyExtension, BodyStructure, Disposition, Language, Location,
        MessageSubtype, MultiPartExtensionData, SinglePartExtensionData, SpecificFields,
    },
    core::{IString, NString, Quoted, Vec1},
};
use nom::{
    branch::alt,
    bytes::streaming::{tag, tag_no_case},
    combinator::{map, opt, value, verify},
    multi::{many0, many1, separated_list0, separated_list1},
    sequence::{delimited, preceded, tuple},
};

use crate::{
    core::{header_value, nil, nstring, spaces, string},
    decode::{IMAPErrorKind, IMAPParseError, IMAPResult},
    envelope::envelope,
};

const EXTENSION_DEPTH: usize = 8;
pub(crate) const BODY_DEPTH: usize = 12;

/// `body = "(" (body-type-1part / body-type-mpart) ")"`
///
/// Note: This parser is recursively defined. Thus, in order to not overflow the stack,
/// it is needed to limit how may recursions are allowed.
pub(crate) fn body(
    remaining_recursions: usize,
) -> impl Fn(&[u8]) -> IMAPResult<&[u8], BodyStructure> {
    move |input: &[u8]| body_limited(input, remaining_recursions)
}

fn body_limited(input: &[u8], remaining_recursions: usize) -> IMAPResult<&[u8], BodyStructure> {
    if remaining_recursions == 0 {
        return Err(nom::Err::Failure(IMAPParseError {
            input,
            kind: IMAPErrorKind::ResponseDepth(BODY_DEPTH),
        }));
    }

    let body_type_1part =
        |input| body_type_1part_limited(input, remaining_recursions.saturating_sub(1));
    let body_type_mpart =
        |input| body_type_mpart_limited(input, remaining_recursions.saturating_sub(1));

    delimited(
        tag(b"("),
        alt((body_type_1part, body_type_mpart, body_type_mpart_childless)),
        tag(b")"),
    )(input)
}

/// `body-type-1part = (
///                     body-type-basic /
///                     body-type-msg /
///                     body-type-text
///                    )
///                    [SP body-ext-1part]`
///
/// Note: This parser is recursively defined. Thus, in order to not overflow the stack,
/// it is needed to limit how may recursions are allowed.
fn body_type_1part_limited(
    input: &[u8],
    remaining_recursions: usize,
) -> IMAPResult<&[u8], BodyStructure> {
    if remaining_recursions == 0 {
        return Err(nom::Err::Failure(IMAPParseError {
            input,
            kind: IMAPErrorKind::ResponseDepth(BODY_DEPTH),
        }));
    }

    let body_type_msg = |input| body_type_msg_limited(input, remaining_recursions);

    let mut parser = tuple((
        alt((
            body_type_msg,
            body_type_text,
            body_type_basic,
            body_type_untyped,
        )),
        opt(preceded(sp, body_ext_1part)),
    ));

    let (remaining, ((basic, specific), extension_data)) = parser(input)?;

    Ok((
        remaining,
        BodyStructure::Single {
            body: Body { basic, specific },
            extension_data,
        },
    ))
}

/// `body-type-basic = media-basic SP body-fields`
///
/// Domino sends two spaces after the subtype of a single part, so every kind of
/// single part accepts more than one there.
///
/// MESSAGE subtype MUST NOT be "RFC822"
pub(crate) fn body_type_basic(input: &[u8]) -> IMAPResult<&[u8], (BasicFields, SpecificFields)> {
    let mut parser = tuple((media_basic, spaces, body_fields));

    let (remaining, ((type_, subtype), _, basic)) = parser(input)?;

    Ok((
        remaining,
        (
            basic,
            SpecificFields::Basic {
                r#type: type_,
                subtype,
            },
        ),
    ))
}

/// A part whose media type and subtype are both NIL.
///
/// Microsoft 365 sends `(NIL NIL NIL NIL NIL "7BIT" 563 NIL NIL NIL NIL)`.
fn body_type_untyped(input: &[u8]) -> IMAPResult<&[u8], (BasicFields, SpecificFields)> {
    map(preceded(tuple((nil, sp, nil, sp)), body_fields), |basic| {
        (basic, SpecificFields::Untyped)
    })(input)
}

/// `body-type-msg = media-message SP
///                 body-fields SP
///                 envelope SP
///                 body SP
///                 body-fld-lines`
///
/// Note: This parser is recursively defined. Thus, in order to not overflow the stack,
/// it is needed to limit how may recursions are allowed.
fn body_type_msg_limited(
    input: &[u8],
    remaining_recursions: usize,
) -> IMAPResult<&[u8], (BasicFields, SpecificFields)> {
    if remaining_recursions == 0 {
        return Err(nom::Err::Failure(IMAPParseError {
            input,
            kind: IMAPErrorKind::ResponseDepth(BODY_DEPTH),
        }));
    }

    // Domino sends `()` for the body of a message that has none.
    let body = |input| {
        alt((
            value(None, tag(b"()")),
            map(
                |input| body_limited(input, remaining_recursions),
                |body| Some(Box::new(body)),
            ),
        ))(input)
    };

    let mut parser = tuple((
        media_message,
        spaces,
        body_fields,
        sp,
        envelope,
        sp,
        body,
        sp,
        body_fld_lines,
    ));

    let (remaining, (subtype, _, basic, _, envelope, _, body_structure, _, number_of_lines)) =
        parser(input)?;

    Ok((
        remaining,
        (
            basic,
            SpecificFields::Message {
                subtype,
                envelope: Box::new(envelope),
                body_structure,
                number_of_lines,
            },
        ),
    ))
}

/// `body-type-text = media-text SP
///                   body-fields SP
///                   body-fld-lines`
pub(crate) fn body_type_text(input: &[u8]) -> IMAPResult<&[u8], (BasicFields, SpecificFields)> {
    let mut parser = tuple((media_text, spaces, body_fields, sp, body_fld_lines));

    let (remaining, (subtype, _, basic, _, number_of_lines)) = parser(input)?;

    Ok((
        remaining,
        (
            basic,
            SpecificFields::Text {
                subtype,
                number_of_lines,
            },
        ),
    ))
}

/// `body-fields = body-fld-param SP
///                body-fld-id SP
///                body-fld-desc SP
///                body-fld-enc SP
///                body-fld-octets`
pub(crate) fn body_fields(input: &[u8]) -> IMAPResult<&[u8], BasicFields> {
    let mut parser = tuple((
        body_fld_param,
        sp,
        body_fld_id,
        sp,
        body_fld_desc,
        sp,
        body_fld_enc,
        sp,
        body_fld_octets,
    ));

    let (remaining, (parameter_list, _, id, _, description, _, content_transfer_encoding, _, size)) =
        parser(input)?;

    Ok((
        remaining,
        BasicFields {
            parameter_list,
            id,
            description,
            content_transfer_encoding,
            size,
        },
    ))
}

/// ```abnf
/// body-fld-param = "("
///                    string SP string
///                    *(SP string SP string)
///                  ")" / nil
/// ```
///
/// mail.ru sends NIL for a value, as in `("boundary" NIL)`. It is kept apart
/// from an empty string.
pub(crate) fn body_fld_param(input: &[u8]) -> IMAPResult<&[u8], Vec<(IString, NString)>> {
    let mut parser = alt((
        delimited(
            tag(b"("),
            // Quirk: See https://github.com/emersion/go-imap/issues/557
            separated_list0(
                sp,
                map(tuple((string, sp, header_value)), |(key, _, value)| (key, value)),
            ),
            tag(b")"),
        ),
        map(nil, |_| vec![]),
    ));

    let (remaining, parsed_body_fld_param) = parser(input)?;

    Ok((remaining, parsed_body_fld_param))
}

#[inline]
/// `body-fld-id = nstring`
pub(crate) fn body_fld_id(input: &[u8]) -> IMAPResult<&[u8], NString> {
    nstring(input)
}

#[inline]
/// `body-fld-desc = nstring`
pub(crate) fn body_fld_desc(input: &[u8]) -> IMAPResult<&[u8], NString> {
    header_value(input)
}

#[inline]
/// `body-fld-enc = (
///                   DQUOTE (
///                     "7BIT" /
///                     "8BIT" /
///                     "BINARY" /
///                     "BASE64"/
///                     "QUOTED-PRINTABLE"
///                   ) DQUOTE
///                 ) / string`
///
/// Simplified...
///
/// `body-fld-enc = string`
///
/// TODO: why the special case?
///
/// # Quirks
///
/// The following erroneous content observed:
///
/// * A NIL value in maddy.
pub(crate) fn body_fld_enc(input: &[u8]) -> IMAPResult<&[u8], Option<IString>> {
    #[cfg(not(feature = "quirk_body_fld_enc_nil_to_empty"))]
    return map(nstring, |enc| enc.0)(input);

    #[cfg(feature = "quirk_body_fld_enc_nil_to_empty")]
    map(nstring, |enc| Some(match enc.0 {
        Some(enc) => enc,
        None => IString::try_from("").unwrap(),
    }))(input)
}

#[inline]
/// `body-fld-octets = number`
///
/// # Quirks
///
/// The following erroneous messages were observed:
///
/// * A negative number, specifically `-1`, in Dovecot.
#[allow(clippy::needless_return)]
pub(crate) fn body_fld_octets(input: &[u8]) -> IMAPResult<&[u8], Option<u64>> {
    alt((
        map(crate::extensions::rev2::number63, Some),
        #[cfg(not(feature = "quirk_rectify_numbers"))]
        value(None, tag("-1")),
        #[cfg(feature = "quirk_rectify_numbers")]
        value(Some(0), tuple((tag("-"), crate::extensions::rev2::number63))),
    ))(input)
}

/// RFC 9051 uses 63-bit body line counts.
pub(crate) fn body_fld_lines(input: &[u8]) -> IMAPResult<&[u8], u64> {
    crate::extensions::rev2::number63(input)
}

/// ```abnf
/// body-ext-1part = body-fld-md5
///                   [SP body-fld-dsp
///                     [SP body-fld-lang
///                       [SP body-fld-loc *(SP body-extension)]
///                     ]
///                   ]
/// ```
///
/// Note: MUST NOT be returned on non-extensible "BODY" fetch.
///
/// Exchange sends `"inline"` for `("inline" NIL)`. No other bare string is taken
/// for a disposition: Exchange was seen sending a description at this position of
/// a multipart.
pub(crate) fn body_ext_1part(input: &[u8]) -> IMAPResult<&[u8], SinglePartExtensionData> {
    let body_fld_dsp = |input| {
        alt((
            body_fld_dsp,
            map(
                delimited(tag(b"\""), tag_no_case(b"inline"), tag(b"\"")),
                |inline| {
                    let inline = core::str::from_utf8(inline).unwrap();
                    Some((IString::Quoted(Quoted::unvalidated(inline)), vec![]))
                },
            ),
        ))(input)
    };

    map(
        tuple((
            body_fld_md5,
            opt(map(
                tuple((
                    preceded(sp, body_fld_dsp),
                    opt(map(
                        tuple((
                            preceded(sp, body_fld_lang),
                            opt(map(
                                tuple((
                                    preceded(sp, body_fld_loc),
                                    many0(preceded(sp, body_extension(EXTENSION_DEPTH))),
                                )),
                                |(location, extensions)| Location {
                                    location,
                                    extensions,
                                },
                            )),
                        )),
                        |(language, tail)| Language { language, tail },
                    )),
                )),
                |(disposition, tail)| Disposition { disposition, tail },
            )),
        )),
        |(md5, tail)| SinglePartExtensionData { md5, tail },
    )(input)
}

#[inline]
/// `body-fld-md5 = nstring`
pub(crate) fn body_fld_md5(input: &[u8]) -> IMAPResult<&[u8], NString> {
    nstring(input)
}

/// `body-fld-dsp = "(" string SP body-fld-param ")" / nil`
///
/// Exchange also sends `(NIL NIL)`, which states no disposition.
#[allow(clippy::type_complexity)]
pub(crate) fn body_fld_dsp(
    input: &[u8],
) -> IMAPResult<&[u8], Option<(IString, Vec<(IString, NString)>)>> {
    alt((
        delimited(
            tag(b"("),
            map(
                tuple((string, sp, body_fld_param)),
                |(string, _, body_fld_param)| Some((string, body_fld_param)),
            ),
            tag(b")"),
        ),
        value(None, tag_no_case(b"(NIL NIL)")),
        map(nil, |_| None),
    ))(input)
}

/// `body-fld-lang = nstring / "(" string *(SP string) ")"`
pub(crate) fn body_fld_lang(input: &[u8]) -> IMAPResult<&[u8], Vec<IString>> {
    alt((
        map(nstring, |nstring| match nstring.0 {
            Some(item) => vec![item],
            None => vec![],
        }),
        delimited(tag(b"("), separated_list1(sp, string), tag(b")")),
    ))(input)
}

#[inline]
/// `body-fld-loc = nstring`
pub(crate) fn body_fld_loc(input: &[u8]) -> IMAPResult<&[u8], NString> {
    nstring(input)
}

/// Future expansion.
///
/// Client implementations MUST accept body-extension fields.
/// Server implementations MUST NOT generate body-extension fields except as defined by
/// future standard or standards-track revisions of this specification.
///
/// ```abnf
/// body-extension = nstring /
///                  number /
///                  "(" body-extension *(SP body-extension) ")"
/// ```
///
/// Note: This parser is recursively defined. Thus, in order to not overflow the stack,
/// it is needed to limit how may recursions are allowed.
pub(crate) fn body_extension(
    remaining_recursions: usize,
) -> impl Fn(&[u8]) -> IMAPResult<&[u8], BodyExtension> {
    move |input: &[u8]| body_extension_limited(input, remaining_recursions)
}

fn body_extension_limited(
    input: &[u8],
    remaining_recursion: usize,
) -> IMAPResult<&[u8], BodyExtension> {
    if remaining_recursion == 0 {
        return Err(nom::Err::Failure(IMAPParseError {
            input,
            kind: IMAPErrorKind::ResponseDepth(EXTENSION_DEPTH),
        }));
    }

    let body_extension =
        |input| body_extension_limited(input, remaining_recursion.saturating_sub(1));

    alt((
        map(nstring, BodyExtension::NString),
        map(crate::extensions::rev2::number63, BodyExtension::Number),
        map(
            delimited(tag(b"("), separated_list1(sp, body_extension), tag(b")")),
            |body_extensions| BodyExtension::List(Vec1::unvalidated(body_extensions)),
        ),
    ))(input)
}

// ---

/// `body-type-mpart = 1*body SP media-subtype [SP body-ext-mpart]`
///
/// Note: This parser is recursively defined. Thus, in order to not overflow the stack,
/// it is needed to limit how may recursions are allowed.
fn body_type_mpart_limited(
    input: &[u8],
    remaining_recursion: usize,
) -> IMAPResult<&[u8], BodyStructure> {
    if remaining_recursion == 0 {
        return Err(nom::Err::Failure(IMAPParseError {
            input,
            kind: IMAPErrorKind::ResponseDepth(BODY_DEPTH),
        }));
    }

    let mut parser = tuple((
        many1(body(remaining_recursion)),
        sp,
        media_subtype,
        opt(preceded(sp, body_ext_mpart)),
    ));

    let (remaining, (bodies, _, subtype, extension_data)) = parser(input)?;

    Ok((
        remaining,
        BodyStructure::Multi {
            bodies,
            subtype,
            extension_data,
        },
    ))
}

fn no_extensions(data: &MultiPartExtensionData) -> bool {
    data.tail
        .as_ref()
        .and_then(|disposition| disposition.tail.as_ref())
        .and_then(|language| language.tail.as_ref())
        .is_none_or(|location| location.extensions.is_empty())
}

/// A multipart without parts, `[nil SP] media-subtype [SP body-ext-mpart]`.
///
/// Gmail, Yandex and QQ Mail leave the parts out, as in
/// `("ALTERNATIVE" ("BOUNDARY" "x") NIL NIL)`. Dovecot sends NIL in their place.
///
/// Such a part is read only up to its location. Further extensions are arbitrary
/// strings and numbers, so with them a single part that lacks its type or subtype
/// would also match.
fn body_type_mpart_childless(input: &[u8]) -> IMAPResult<&[u8], BodyStructure> {
    map(
        tuple((
            opt(tuple((nil, sp))),
            media_subtype,
            opt(preceded(sp, verify(body_ext_mpart, no_extensions))),
        )),
        |(_, subtype, extension_data)| BodyStructure::Multi {
            bodies: vec![],
            subtype,
            extension_data,
        },
    )(input)
}

/// ```abnf
/// body-ext-mpart = body-fld-param
///                   [SP body-fld-dsp
///                     [SP body-fld-lang
///                       [SP body-fld-loc *(SP body-extension)]
///                     ]
///                   ]
/// ```
///
/// Note: MUST NOT be returned on non-extensible "BODY" fetch.
pub(crate) fn body_ext_mpart(input: &[u8]) -> IMAPResult<&[u8], MultiPartExtensionData> {
    map(
        tuple((
            body_fld_param,
            opt(map(
                tuple((
                    preceded(sp, body_fld_dsp),
                    opt(map(
                        tuple((
                            preceded(sp, body_fld_lang),
                            opt(map(
                                tuple((
                                    preceded(sp, body_fld_loc),
                                    many0(preceded(sp, body_extension(EXTENSION_DEPTH))),
                                )),
                                |(location, extensions)| Location {
                                    location,
                                    extensions,
                                },
                            )),
                        )),
                        |(language, tail)| Language { language, tail },
                    )),
                )),
                |(disposition, tail)| Disposition { disposition, tail },
            )),
        )),
        |(parameter_list, tail)| MultiPartExtensionData {
            parameter_list,
            tail,
        },
    )(input)
}

// ---

/// `media-basic = (
///                  ( DQUOTE
///                    (
///                      "APPLICATION" /
///                      "AUDIO" /
///                      "IMAGE" /
///                      "MESSAGE" /
///                      "VIDEO"
///                    ) DQUOTE
///                  ) / string
///                ) SP media-subtype`
///
/// Simplified...
///
/// `media-basic = string SP media-subtype`
///
/// TODO: Why the special case?
///
/// Defined in [MIME-IMT]
pub(crate) fn media_basic(input: &[u8]) -> IMAPResult<&[u8], (IString, IString)> {
    let mut parser = tuple((string, sp, media_subtype));

    let (remaining, (type_, _, subtype)) = parser(input)?;

    Ok((remaining, (type_, subtype)))
}

#[inline]
/// `media-subtype = string`
///
/// Defined in [MIME-IMT]
pub(crate) fn media_subtype(input: &[u8]) -> IMAPResult<&[u8], IString> {
    string(input)
}

#[inline]
/// RFC 9051 section 9, media-message.
pub(crate) fn media_message(input: &[u8]) -> IMAPResult<&[u8], MessageSubtype> {
    alt((
        map(tag_no_case(b"\"MESSAGE\" \"RFC822\""), |_| MessageSubtype::Rfc822),
        map(tag_no_case(b"\"MESSAGE\" \"GLOBAL\""), |_| MessageSubtype::Global),
    ))(input)
}

/// `media-text = DQUOTE "TEXT" DQUOTE SP media-subtype`
///
/// Defined in [MIME-IMT]
///
/// "text" "?????" basic specific-for-text extension
pub(crate) fn media_text(input: &[u8]) -> IMAPResult<&[u8], IString> {
    let mut parser = preceded(tag_no_case(b"\"TEXT\" "), media_subtype);

    let (remaining, media_subtype) = parser(input)?;

    Ok((remaining, media_subtype))
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use core::num::NonZeroU32;
    use std::{dbg, println};

    use imap_types::{
        core::Literal,
        fetch::MessageDataItem,
        response::{Data, Response},
    };

    use super::*;
    use crate::{
        ResponseCodec,
        decode::Decoder,
        testing::{kat_inverse_response, known_answer_test_encode},
    };

    #[test]
    fn test_parse_media_basic() {
        media_basic(b"\"application\" \"xxx\"").unwrap();
        media_basic(b"\"unknown\" \"test\"").unwrap();
        media_basic(b"\"x\" \"xxx\"").unwrap();
    }

    #[test]
    fn test_parse_media_message() {
        media_message(b"\"message\" \"rfc822\"").unwrap();
    }

    #[test]
    fn test_parse_media_text() {
        media_text(b"\"text\" \"html\"").unwrap();
    }

    #[test]
    fn test_parse_body_ext_1part() {
        for test in [
            b"nil|xxx".as_ref(),
            b"\"md5\"|xxx".as_ref(),
            b"\"md5\" nil|xxx".as_ref(),
            b"\"md5\" (\"dsp\" nil)|xxx".as_ref(),
            b"\"md5\" (\"dsp\" (\"key\" \"value\")) nil|xxx".as_ref(),
            b"\"md5\" (\"dsp\" (\"key\" \"value\")) \"swedish\"|xxx".as_ref(),
            b"\"md5\" (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\")|xxx".as_ref(),
            b"\"md5\" (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") nil|xxx".as_ref(),
            b"\"md5\" (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") \"loc\"|xxx".as_ref(),
            b"\"md5\" (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") \"loc\" (1 \"2\" (nil 4))|xxx".as_ref(),
            b"\"AABB\" NIL NIL NIL 1337|xxx",
            b"\"AABB\" NIL NIL NIL (1337)|xxx",
            b"\"AABB\" NIL NIL NIL (1337 1337)|xxx",
            b"\"AABB\" NIL NIL NIL (1337 (1337 (1337 \"FOO\" {0}\r\n)))|xxx",
        ]
        .iter()
        {
            let (rem, out) = body_ext_1part(test).unwrap();
            println!("{out:?}");
            assert_eq!(rem, b"|xxx");
        }
    }

    #[test]
    fn test_body_rec() {
        let _ = body(8)(str::repeat("(", 1_000_000).as_bytes());
    }

    #[test]
    fn test_body_rec_message() {
        // `depth` message/rfc822 parts, each encapsulating the next.
        let nested = |depth: usize| {
            let message = r#"("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 1 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) "#;
            let text = r#"("TEXT" "PLAIN" NIL NIL NIL "7BIT" 1 1)"#;
            format!("{}{}{}", message.repeat(depth), text, " 1)".repeat(depth))
        };

        // Encapsulated messages must count against the same limit as multiparts.
        assert!(body(BODY_DEPTH)(nested(BODY_DEPTH - 2).as_bytes()).is_ok());
        assert!(matches!(
            body(BODY_DEPTH)(nested(BODY_DEPTH - 1).as_bytes()),
            Err(nom::Err::Failure(IMAPParseError {
                kind: IMAPErrorKind::ResponseDepth(BODY_DEPTH),
                ..
            }))
        ));

        let _ = body(8)(nested(100_000).as_bytes());
    }

    #[test]
    fn test_parse_body_ext_mpart() {
        for test in [
            b"nil|xxx".as_ref(),
            b"(\"key\" \"value\")|xxx".as_ref(),
            b"(\"key\" \"value\") nil|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" nil)|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) nil|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) \"swedish\"|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\")|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") nil|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") \"loc\"|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") \"loc\" (1 \"2\" (nil 4))|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") \"loc\" (1 \"2\" (nil 4) {0}\r\n)|xxx".as_ref(),
            b"(\"key\" \"value\") (\"dsp\" (\"key\" \"value\")) (\"german\" \"russian\") \"loc\" {0}\r\n {0}\r\n|xxx".as_ref(),
        ]
            .iter()
        {
            let (rem, out) = body_ext_mpart(test).unwrap();
            println!("{out:?}");
            assert_eq!(rem, b"|xxx");
        }
    }

    #[test]
    fn test_parse_body() {
        dbg!(body(9)(b"((((((({0}\r\n {0}\r\n NIL NIL NIL {0}\r\n 0 \"FOO\" NIL NIL \"LOCATION\" 1337) \"mixed\") \"mixed\") \"mixed\") \"mixed\") \"mixed\") \"mixed\")|xxx").unwrap());
    }

    #[test]
    fn test_kat_inverse_response_data() {
        kat_inverse_response(&[(
            b"* 3372220415 FETCH (BODYSTRUCTURE ((((((({0}\r\n {0}\r\n NIL NIL NIL {0}\r\n 0 \"FOO\" NIL NIL \"LOCATION\" 1337) \"mixed\") \"mixed\") \"mixed\") \"mixed\") \"mixed\") \"mixed\"))\r\n".as_ref(),
            b"".as_ref(),
            Response::Data(Data::Fetch {
                seq: NonZeroU32::try_from(3372220415).unwrap(),
                items: Vec1::from(MessageDataItem::BodyStructure(
                    BodyStructure::Multi {
                        bodies: vec![BodyStructure::Multi {
                            bodies: vec![BodyStructure::Multi {
                                bodies: vec![BodyStructure::Multi {
                                    bodies: vec![BodyStructure::Multi {
                                        bodies: vec![BodyStructure::Multi {
                                            bodies: vec![BodyStructure::Single {
                                                body: Body {
                                                    basic: BasicFields {
                                                        parameter_list: vec![],
                                                        id: NString(None),
                                                        description: NString(None),
                                                        content_transfer_encoding: Some(IString::from(
                                                            Literal::try_from(b"".as_ref())
                                                                .unwrap(),
                                                        )),
                                                        size: Some(0),
                                                    },
                                                    specific: SpecificFields::Basic {
                                                        r#type: IString::from(
                                                            Literal::try_from(b"".as_ref())
                                                                .unwrap(),
                                                        ),
                                                        subtype: IString::from(
                                                            Literal::try_from(b"".as_ref())
                                                                .unwrap(),
                                                        ),
                                                    },
                                                },
                                                extension_data: Some(SinglePartExtensionData {
                                                    md5: NString::try_from("FOO").unwrap(),
                                                    tail: Some(Disposition{
                                                        disposition: None,
                                                        tail: Some(Language {
                                                            language: vec![],
                                                            tail: Some(Location{
                                                                location: NString::try_from("LOCATION").unwrap(),
                                                                extensions: vec![BodyExtension::Number(1337)],
                                                            })
                                                        })
                                                    })
                                                }),
                                            }],
                                            subtype: IString::try_from("mixed").unwrap(),
                                            extension_data: None,
                                        }],
                                        subtype: IString::try_from("mixed").unwrap(),
                                        extension_data: None,
                                    }],
                                    subtype: IString::try_from("mixed").unwrap(),
                                    extension_data: None,
                                }],
                                subtype: IString::try_from("mixed").unwrap(),
                                extension_data: None,
                            }],
                            subtype: IString::try_from("mixed").unwrap(),
                            extension_data: None,
                        }],
                        subtype: IString::try_from("mixed").unwrap(),
                        extension_data: None,
                    },
                )),
            }),
        )]);
    }

    #[test]
    fn test_encode_single_part_extension_data() {
        let tests = [(
            SinglePartExtensionData {
                md5: NString(None),
                tail: Some(Disposition {
                    disposition: None,
                    tail: Some(Language {
                        language: vec![],
                        tail: Some(Location {
                            location: NString::from(Quoted::try_from("").unwrap()),
                            extensions: vec![],
                        }),
                    }),
                }),
            },
            b"NIL NIL NIL \"\"".as_ref(),
        )];

        for test in tests {
            known_answer_test_encode(test);
        }
    }

    #[test]
    fn test_number_quirk() {
        assert_eq!(body_fld_octets(b"0)").unwrap().1, Some(0));
        assert_eq!(body_fld_octets(b"1)").unwrap().1, Some(1));

        #[cfg(not(feature = "quirk_rectify_numbers"))]
        {
            assert!(dbg!(body_fld_octets(b"-0)")).is_err());
            assert_eq!(body_fld_octets(b"-1)").unwrap().1, None);
            assert!(body_fld_octets(b"-999999)").is_err());
        }

        #[cfg(feature = "quirk_rectify_numbers")]
        {
            assert_eq!(body_fld_octets(b"-0)").unwrap().1, Some(0));
            assert_eq!(body_fld_octets(b"-1)").unwrap().1, Some(0));
            assert_eq!(body_fld_octets(b"-999999)").unwrap().1, Some(0));
        }
    }

    #[cfg(not(any(feature = "quirk_rectify_numbers", feature = "quirk_body_fld_enc_nil_to_empty")))]
    #[test]
    fn missing_fields_are_not_empty_or_zero() {
        for (input, missing) in [
            (b"NIL NIL NIL NIL -1)".as_slice(), true),
            (b"NIL NIL NIL \"\" 0)", false),
        ] {
            let (rest, fields) = body_fields(input).unwrap();
            assert_eq!(rest, b")");
            assert_eq!(fields.content_transfer_encoding.is_none(), missing);
            assert_eq!(fields.size.is_none(), missing);
        }
    }

    fn structure(input: &str) -> BodyStructure<'_> {
        let (rest, structure) = body(8)(input.as_bytes()).unwrap();
        assert!(rest.is_empty(), "{input}");
        structure
    }

    #[test]
    fn a_parameter_value_of_nil_is_not_an_empty_string() {
        let (rest, parameters) = body_fld_param(b"(\"boundary\" NIL \"charset\" \"\"))").unwrap();
        assert_eq!(rest, b")");
        assert_eq!(
            parameters,
            vec![
                (IString::try_from("boundary").unwrap(), NString(None)),
                (
                    IString::try_from("charset").unwrap(),
                    NString::try_from("").unwrap()
                ),
            ]
        );
        assert!(body_fld_param(b"(NIL \"x\"))").is_err());
    }

    #[test]
    fn generated_multipart_location_boundary() {
        // The two shapes in only_childless_multiparts_stop_at_location.
        for wire in [
            r#"(NIL "" NIL NIL NIL NIL)"#,
            r#"((NIL "") "" NIL NIL NIL NIL 7)"#,
        ] {
            known_answer_test_encode((structure(wire), wire.as_bytes()));
        }
        assert!(body(8)(br#"(NIL "" NIL NIL NIL NIL 7)"#).is_err());
    }

    #[test]
    fn a_multipart_without_parts_is_read_in_each_spelling() {
        for (input, expected) in [
            (r#"("ALTERNATIVE" ("BOUNDARY" "x") NIL NIL)"#, "ALTERNATIVE"),
            (r#"("RELATED" NIL ("ATTACHMENT" NIL) NIL)"#, "RELATED"),
            (r#"("ALTERNATIVE")"#, "ALTERNATIVE"),
            (
                r#"(NIL "alternative" ("boundary" "x") NIL NIL NIL)"#,
                "alternative",
            ),
        ] {
            let BodyStructure::Multi {
                bodies, subtype, ..
            } = structure(input)
            else {
                panic!("{input}")
            };
            assert!(bodies.is_empty(), "{input}");
            assert_eq!(subtype, IString::try_from(expected).unwrap());
        }
        // A single part that lacks its subtype or type is not a multipart.
        for input in [
            r#"("APPLICATION" NIL NIL NIL "base64" 356)"#,
            r#"("APPLICATION" NIL NIL NIL NIL "base64" 356)"#,
            r#"("TEXT" ("CHARSET" "x") NIL NIL "base64" 356 5)"#,
            r#"(NIL "PLAIN" NIL NIL NIL "7BIT" 5 1)"#,
            r#"("ALTERNATIVE" "BOUNDARY")"#,
            "()",
            "(NIL)",
        ] {
            assert!(body(8)(input.as_bytes()).is_err(), "{input}");
        }
    }

    #[test]
    fn a_part_without_a_type_keeps_its_other_fields() {
        let BodyStructure::Single { body, .. } =
            structure(r#"(NIL NIL NIL NIL NIL "7BIT" 563 NIL NIL NIL NIL)"#)
        else {
            panic!()
        };
        assert_eq!(body.specific, SpecificFields::Untyped);
        assert_eq!(body.basic.size, Some(563));
    }

    #[test]
    fn a_message_without_a_body_keeps_its_envelope() {
        // Domino also sends two spaces after the subtype.
        let BodyStructure::Single { body, .. } = structure(
            r#"("message" "rfc822"  NIL NIL NIL "7BIT" 787 (NIL "s" NIL NIL NIL NIL NIL NIL NIL NIL) () 0 NIL NIL NIL)"#,
        ) else {
            panic!()
        };
        let SpecificFields::Message {
            envelope,
            body_structure,
            ..
        } = body.specific
        else {
            panic!()
        };
        assert_eq!(envelope.subject, NString::try_from("s").unwrap());
        assert_eq!(body_structure, None);
    }

    #[test]
    fn exchange_dispositions_are_read_only_where_it_sends_them() {
        let disposition = |input| {
            let BodyStructure::Single { extension_data, .. } = structure(input) else {
                panic!()
            };
            extension_data.unwrap().tail.unwrap().disposition
        };
        assert_eq!(
            disposition(r#"("text" "plain" NIL NIL NIL "7BIT" 850 31 NIL "inline" NIL NIL)"#),
            Some((IString::try_from("inline").unwrap(), vec![]))
        );
        assert_eq!(
            disposition(
                r#"("application" "msword" NIL NIL NIL "base64" 50446 NIL (NIL NIL) NIL NIL)"#
            ),
            None
        );
        assert_eq!(
            disposition(r#"("text" "plain" NIL NIL NIL "7BIT" 850 31 NIL ("description" NIL))"#),
            Some((IString::try_from("description").unwrap(), vec![]))
        );
        // Another bare string may be something else, such as a description.
        assert!(
            body(8)(
                br#"("text" "plain" NIL NIL NIL "7BIT" 850 31 NIL "part description" NIL NIL)"#
            )
            .is_err()
        );
        // Exchange puts a description here in a multipart.
        assert!(
            body(8)(
                br#"(("text" "plain" NIL NIL NIL "7BIT" 1 1) "mixed" ("boundary" "x") "Multipart message" NIL)"#
            )
            .is_err()
        );
    }

    #[test]
    fn structures_without_a_standard_form_encode_to_one_that_reads_back() {
        for (input, canonical) in [
            (
                r#"("ALTERNATIVE" ("BOUNDARY" "x") NIL NIL)"#,
                r#"(NIL "ALTERNATIVE" ("BOUNDARY" "x") NIL NIL)"#,
            ),
            (
                r#"("message" "rfc822"  NIL NIL NIL "7BIT" 787 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) () 0)"#,
                r#"("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 787 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) () 0)"#,
            ),
            (
                r#"(nil nil nil nil nil "7BIT" 563 nil)"#,
                r#"(NIL NIL NIL NIL NIL "7BIT" 563 NIL)"#,
            ),
            (
                r#"("a" "b" ("boundary" nil) NIL NIL "7BIT" 1)"#,
                r#"("a" "b" ("boundary" NIL) NIL NIL "7BIT" 1)"#,
            ),
        ] {
            let decoded = structure(input);
            known_answer_test_encode((decoded.clone(), canonical.as_bytes()));
            assert_eq!(structure(canonical), decoded);
        }
    }

    /// Reproducer from a Mail.ru `FETCH` response.
    #[test]
    fn test_body_fld_param_nil_mailru_fetch() {
        let input = b"* 2010 FETCH (UID 154395 FLAGS (\\Seen) ENVELOPE (\"Fri, 17 Apr 2026 14:15:28 +0000\" \"subject\" ((\"name\" NIL \"local\" \"example.org\")) NIL NIL ((\"\" NIL \"local\" \"example.org\")) NIL NIL NIL \"<id@example.org>\") BODYSTRUCTURE ((\"text\" \"plain\" (\"charset\" \"US-ASCII\") NIL NIL \"8bit\" 7078 0 NIL NIL NIL NIL)(\"text\" \"html\" (\"charset\" \"utf-8\") NIL NIL \"quoted-printable\" 37865 0 NIL NIL NIL NIL) \"alternative\" (\"boundary\" NIL)))\r\n";

        let (remaining, response) = ResponseCodec::default().decode(input).unwrap();
        assert!(remaining.is_empty());
        assert!(matches!(response, Response::Data(Data::Fetch { .. })));
    }
}
