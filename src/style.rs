//! HTML living standard 3.2.6.5 The `style` attribute:
//!
//! > All HTML elements may have the `style` content attribute set.
//! > This is a style attribute as defined by [CSS Style Attributes](CSSATTR).
//!
//! CSSATTR 3. Syntax and Parsing
//!
//! The value of the style attribute must match the syntax of the contents of a CSS
//! declaration block (excluding the delimiting braces), whose formal grammar is given
//! below in the terms and conventions of the CSS core grammar:
//!
//! ```yacc
//! style-attribute
//!   : S* declaration-list
//!   ;
//!
//! declaration-list
//!     : declaration [ ';' S* declaration-list ]?
//!     | at-rule declaration-list
//!     | /* empty */
//!     ;
//! ```
//!
//! > Note that because there is no open brace delimiting the declaration list in
//! > the CSS style attribute syntax, a close brace (`}`) in the style attribute's
//! > value does not terminate the style data: it is merely an invalid token.
//!
//! > [...] Although the grammar allows it, no at-rule valid in style attributes is
//! > define[d] at the moment. The forward-compatible parsing rules are such that
//! > a declaration following an at-rule is *not* ignored
//!
//! [CSSATTR]: https://w3c.github.io/csswg-drafts/css-style-attr/
use std::collections::HashSet;

use cssparser::{
    BasicParseErrorKind, DeclarationParser, ParseError, ParseErrorKind, Parser, ParserState, ToCss,
    Token,
};

use url::Url;

use crate::UrlRelative;

/// Filters `style` to only keep the declarations whose property name are listed in
/// `names`. Also normalises the style attribute by stripping broken declarations
/// and constructs per [CSSATTR] rules.
pub fn filter_style_attribute<'a>(
    style: &str,
    names: &HashSet<String>,
    url_relative: &UrlRelative<'a>,
    url_schemes: &HashSet<&'a str>,
) -> String {
    // add room for the trailing semicolon because we lazy
    let mut out = String::with_capacity(style.len() + 1);

    let mut p = Parser::new(style);

    loop {
        let position_before_parse = p.position();
        match parse_one_declaration(&mut p, names, url_relative, url_schemes) {
            Ok((name, value)) => {
                if !name.is_empty() {
                    out.push_str(&name);
                    out.push(':');
                    out.push_str(&value);
                    out.push(';');
                }
            }
            Err(e) => match e.kind {
                ParseErrorKind::Basic(BasicParseErrorKind::EndOfInput) => break,
                ParseErrorKind::Basic(BasicParseErrorKind::UnexpectedToken) => {
                    let position_after_parse = p.position();
                    // scan to the next semicolon, if we didn't already hit one
                    if !p
                        .slice(position_before_parse..position_after_parse)
                        .trim_end()
                        .ends_with(';')
                    {
                        advance(&mut p);
                    }
                }
                ParseErrorKind::Basic(BasicParseErrorKind::TooManyNestedBlocks) => return String::new(),
                _ => unreachable!(
                    "parse_one_declaration should only attempt to parse an ident, a colon, \
                    or a Declaration, so its only errors should be EOF or an unexpected token: {:?}",
                    e.kind,
                ),
            },
        }
    }
    if !out.is_empty() {
        // remove trailing semicolon (?)
        out.pop();
    }
    out
}

/// The builtin parse_one_declaration errors on a declaration list, that is not what we want.
///
/// Also we don't need the errorneous slice on failure, since we just skip.
///
/// Finally, add property filtering directly so we don't need to pay for the
/// `DeclarationParser::parse_value` if the property is not whitelisted. If
/// a property is filtered out, it gets parsed as `("", "")`.
pub fn parse_one_declaration<'i, 'a>(
    input: &mut Parser<'i>,
    valid_properties: &HashSet<String>,
    url_relative: &UrlRelative<'a>,
    url_schemes: &HashSet<&'a str>,
) -> Result<(cssparser::CowRcStr<'i>, String), ParseError<()>> {
    let name = input.expect_ident()?.clone();
    
    // CSS variables are case-sensitive, but properties are case-insensitive
    //
    // https://www.w3.org/TR/css-syntax-3/#style-rules
    //
    // > Unless otherwise specified, property names are ASCII case-insensitive.
    // >
    // > NOTE: The names of Custom Properties [CSS-VARIABLES] are case-sensitive.
    let name = if name.starts_with("--") { name.to_string() } else { name.to_ascii_lowercase() };

    if !valid_properties.contains(&*name) {
        advance(input);
        return Ok(("".into(), String::new()));
    }
    input.expect_colon()?;
    Declarations(url_relative, url_schemes).parse_value(name.into(), input, &input.state())
}

struct Declarations<'x, 'a: 'x>(&'x UrlRelative<'a>, &'x HashSet<&'a str>);
impl<'a, 'i> DeclarationParser<'i> for Declarations<'_, 'a> {
    type Declaration = (cssparser::CowRcStr<'i>, String);
    type Error = ();

    fn parse_value(
        &mut self,
        name: cssparser::CowRcStr<'i>,
        input: &mut Parser<'i>,
        _declaration_start: &ParserState,
    ) -> Result<Self::Declaration, cssparser::ParseError<Self::Error>> {
        let Declarations(url_relative, url_schemes) = self;
        let mut value = String::new();
        loop {
            let t = match input.next() {
                Err(e) if e.kind == cssparser::BasicParseErrorKind::EndOfInput => &Token::Semicolon,
                t => t?,
            };
            use Token::*;
            match t {
                Semicolon => {
                    if value.chars().all(char::is_whitespace) {
                        return Ok(("".into(), String::new()));
                    }
                    break;
                }

                BadString(_) | BadUrl(_) => {
                    let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                    return Err(ParseError::from_basic_kind(err));
                }

                UnquotedUrl(url_value) => {
                    if !value.is_empty() && value.chars().last() != Some(' ') {
                        value.push(' ');
                    }
                    sanitize_unquoted_url(&mut value, &url_value, &url_relative, &url_schemes)?;
                    continue;
                }

                Function(name) if name.eq_ignore_ascii_case("url") => {
                    if !value.is_empty() && value.chars().last() != Some(' ') {
                        value.push(' ');
                    }
                    sanitize_function_url(input, &mut value, &url_relative, &url_schemes)?;
                    continue;
                }

                Function(name)
                    if name.eq_ignore_ascii_case("image")
                        || name.eq_ignore_ascii_case("image-set")
                        || name.eq_ignore_ascii_case("-webkit-image-set") =>
                {
                    if !value.is_empty() && value.chars().last() != Some(' ') {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                    sanitize_function_image_set(input, &mut value, &url_relative, &url_schemes)?;
                    continue;
                }

                Function(name) if is_known_css_function(name) => {
                    if !value.is_empty() && value.chars().last() != Some(' ') {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                    sanitize_function(input, &mut value, &url_relative, &url_schemes)?;
                    continue;
                }

                // The arguments of any other function are not checked, so the whole declaration goes.
                Function(_) => {
                    let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                    return Err(ParseError::from_basic_kind(err));
                }

                _ => (),
            }
            if !value.is_empty() && value.chars().last() != Some(' ') {
                value.push(' ');
            }
            let Ok(_) = t.to_css(&mut value) else {
                let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                return Err(ParseError::from_basic_kind(err));
            };
        }
        if value.chars().all(char::is_whitespace) {
            Err(ParseError::from_basic_kind(
                cssparser::BasicParseErrorKind::EndOfInput,
            ))
        } else {
            Ok((name, value))
        }
    }
}

fn sanitize_unquoted_url(
    mut value: &mut String,
    url_value: &cssparser::CowRcStr<'_>,
    url_relative: &UrlRelative<'_>,
    url_schemes: &HashSet<&'_ str>,
) -> Result<(), cssparser::ParseError<()>> {
    let url = match Url::parse(url_value) {
        Ok(url) if url_schemes.contains(url.scheme()) => Some(url.as_str().into()),
        Err(url::ParseError::RelativeUrlWithoutBase)
            if !matches!(url_relative, UrlRelative::Deny) =>
        {
            url_relative.evaluate(&url_value)
        }
        _ => None,
    };
    if let Some(url) = url {
        // add quotes to URLs,
        // because the relative URL rewriter might have done something
        value.push_str("url(");
        let Ok(_) = Token::QuotedString(url[..].into()).to_css(&mut value) else {
            let err = cssparser::BasicParseErrorKind::UnexpectedToken;
            return Err(ParseError::from_basic_kind(err));
        };
        value.push_str(")");
        Ok(())
    } else {
        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
        Err(ParseError::from_basic_kind(err))
    }
}

fn sanitize_function_url<'i>(
    input: &mut Parser<'i>,
    mut value: &mut String,
    url_relative: &UrlRelative<'_>,
    url_schemes: &HashSet<&'_ str>,
) -> Result<(), cssparser::ParseError<()>> {
    let url_value = input.parse_nested_block(|p| {
        // this is how quoted urls are parsed
        // unquoted urls are handled above
        let url_value = match p.next() {
            Ok(Token::QuotedString(url_value)) => url_value.to_string(),
            _ => {
                let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                return Err(ParseError::from_basic_kind(err));
            }
        };
        // url must contain a string, and nothing else
        if let Err(e) = p.next() {
            if e.kind == BasicParseErrorKind::EndOfInput {
                return Ok(url_value);
            }
        }
        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
        return Err(ParseError::from_basic_kind(err));
    })?;
    let url = match Url::parse(&url_value) {
        Ok(url) if url_schemes.contains(url.scheme()) => Some(url.as_str().into()),
        Err(url::ParseError::RelativeUrlWithoutBase)
            if !matches!(url_relative, UrlRelative::Deny) =>
        {
            url_relative.evaluate(&url_value)
        }
        _ => None,
    };
    if let Some(url) = url {
        value.push_str("url(");
        let Ok(_) = Token::QuotedString(url[..].into()).to_css(&mut value) else {
            let err = cssparser::BasicParseErrorKind::UnexpectedToken;
            return Err(ParseError::from_basic_kind(err));
        };
        value.push_str(")");
        Ok(())
    } else {
        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
        Err(ParseError::from_basic_kind(err))
    }
}

fn sanitize_function_image_set<'i>(
    input: &mut Parser<'i>,
    mut value: &mut String,
    url_relative: &UrlRelative<'_>,
    url_schemes: &HashSet<&'_ str>,
) -> Result<(), cssparser::ParseError<()>> {
    input.parse_nested_block(|p| {
        let mut first = true;
        loop {
            match p.next() {
                Ok(Token::UnquotedUrl(url_value)) => {
                    if !first {
                        value.push(' ');
                    }
                    sanitize_unquoted_url(value, url_value, url_relative, url_schemes)?;
                }
                Ok(Token::Function(name)) if name.eq_ignore_ascii_case("url") => {
                    if !first {
                        value.push(' ');
                    }
                    sanitize_function_url(p, value, url_relative, url_schemes)?;
                }
                Ok(t @ Token::Function(name))
                    if name.eq_ignore_ascii_case("image")
                        || name.eq_ignore_ascii_case("image-set")
                        || name.eq_ignore_ascii_case("-webkit-image-set") =>
                {
                    if !first {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                    sanitize_function_image_set(p, value, url_relative, url_schemes)?;
                }
                Ok(t @ Token::Function(name)) if is_known_css_function(name) => {
                    if !first {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                    sanitize_function(p, value, url_relative, url_schemes)?;
                }
                Ok(Token::Function(_)) => {
                    let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                    return Err(ParseError::from_basic_kind(err));
                }
                Ok(Token::QuotedString(url_value)) => {
                    if !first {
                        value.push(' ');
                    }
                    let url = match Url::parse(&url_value) {
                        Ok(url) if url_schemes.contains(url.scheme()) => Some(url.as_str().into()),
                        Err(url::ParseError::RelativeUrlWithoutBase)
                            if !matches!(url_relative, UrlRelative::Deny) =>
                        {
                            url_relative.evaluate(&url_value)
                        }
                        _ => None,
                    };
                    if let Some(url) = url {
                        value.push_str("url(");
                        let Ok(_) = Token::QuotedString(url[..].into()).to_css(&mut value) else {
                            let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                            return Err(ParseError::from_basic_kind(err));
                        };
                        value.push_str(")");
                    } else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    }
                }
                Ok(t) => {
                    if t.is_parse_error() {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    }
                    if !first && t != &Token::Comma {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                }
                Err(e) if e.kind == BasicParseErrorKind::EndOfInput => break Ok(()),
                Err(e) => return Err(e.into()),
            }
            first = false;
        }
    })?;
    value.push(')');
    Ok(())
}

fn sanitize_function<'i>(
    input: &mut Parser<'i>,
    mut value: &mut String,
    url_relative: &UrlRelative<'_>,
    url_schemes: &HashSet<&'_ str>,
) -> Result<(), cssparser::ParseError<()>> {
    input.parse_nested_block(|p| {
        let mut first = true;
        loop {
            match p.next() {
                Ok(Token::UnquotedUrl(url_value)) => {
                    if !first {
                        value.push(' ');
                    }
                    sanitize_unquoted_url(value, url_value, url_relative, url_schemes)?;
                }
                Ok(Token::Function(name)) if name.eq_ignore_ascii_case("url") => {
                    if !first {
                        value.push(' ');
                    }
                    sanitize_function_url(p, value, url_relative, url_schemes)?;
                }
                Ok(t @ Token::Function(name))
                    if name.eq_ignore_ascii_case("image")
                        || name.eq_ignore_ascii_case("image-set")
                        || name.eq_ignore_ascii_case("-webkit-image-set") =>
                {
                    if !first {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                    sanitize_function_image_set(p, value, url_relative, url_schemes)?;
                }
                Ok(t @ Token::Function(name)) if is_known_css_function(name) => {
                    if !first {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                    sanitize_function(p, value, url_relative, url_schemes)?;
                }
                Ok(Token::Function(_)) => {
                    let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                    return Err(ParseError::from_basic_kind(err));
                }
                Ok(t) => {
                    if t.is_parse_error() {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    }
                    if !first && t != &Token::Comma {
                        value.push(' ');
                    }
                    let Ok(_) = t.to_css(&mut value) else {
                        let err = cssparser::BasicParseErrorKind::UnexpectedToken;
                        return Err(ParseError::from_basic_kind(err));
                    };
                }
                Err(e) if e.kind == BasicParseErrorKind::EndOfInput => break Ok(()),
                Err(e) => return Err(e.into()),
            }
            first = false;
        }
    })?;
    value.push(')');
    Ok(())
}

fn is_known_css_function(name: &str) -> bool {
    // NOTE: we can't allow `var` or `attr`, because we have no way to check
    // if the variable has a URL in it, so we can't sanitize it
    name.eq_ignore_ascii_case("abs")
        || name.eq_ignore_ascii_case("acos")
        || name.eq_ignore_ascii_case("alpha")
        || name.eq_ignore_ascii_case("asin")
        || name.eq_ignore_ascii_case("atan")
        || name.eq_ignore_ascii_case("atan2")
        || name.eq_ignore_ascii_case("asin")
        || name.eq_ignore_ascii_case("blur")
        || name.eq_ignore_ascii_case("brightness")
        || name.eq_ignore_ascii_case("calc")
        || name.eq_ignore_ascii_case("circle")
        || name.eq_ignore_ascii_case("clamp")
        || name.eq_ignore_ascii_case("color-mix")
        || name.eq_ignore_ascii_case("color")
        || name.eq_ignore_ascii_case("conic-gradient")
        || name.eq_ignore_ascii_case("contrast-color")
        || name.eq_ignore_ascii_case("contrast")
        || name.eq_ignore_ascii_case("cos")
        || name.eq_ignore_ascii_case("counter")
        || name.eq_ignore_ascii_case("counters")
        || name.eq_ignore_ascii_case("cross-fade")
        || name.eq_ignore_ascii_case("cubic-bezier")
        || name.eq_ignore_ascii_case("device-cmyk")
        || name.eq_ignore_ascii_case("drop-shadow")
        || name.eq_ignore_ascii_case("ellipse")
        || name.eq_ignore_ascii_case("exp")
        || name.eq_ignore_ascii_case("fit-content")
        || name.eq_ignore_ascii_case("grayscale")
        || name.eq_ignore_ascii_case("hsl")
        || name.eq_ignore_ascii_case("hsla")
        || name.eq_ignore_ascii_case("hue-rotate")
        || name.eq_ignore_ascii_case("hwb")
        || name.eq_ignore_ascii_case("hypot")
        || name.eq_ignore_ascii_case("inset")
        || name.eq_ignore_ascii_case("invert")
        || name.eq_ignore_ascii_case("lab")
        || name.eq_ignore_ascii_case("lch")
        || name.eq_ignore_ascii_case("light-dark")
        || name.eq_ignore_ascii_case("linear-gradient")
        || name.eq_ignore_ascii_case("linear")
        || name.eq_ignore_ascii_case("log")
        || name.eq_ignore_ascii_case("matrix")
        || name.eq_ignore_ascii_case("matrix3d")
        || name.eq_ignore_ascii_case("max")
        || name.eq_ignore_ascii_case("min")
        || name.eq_ignore_ascii_case("minmax")
        || name.eq_ignore_ascii_case("mod")
        || name.eq_ignore_ascii_case("oklab")
        || name.eq_ignore_ascii_case("oklch")
        || name.eq_ignore_ascii_case("opacity")
        || name.eq_ignore_ascii_case("path")
        || name.eq_ignore_ascii_case("perspective")
        || name.eq_ignore_ascii_case("polygon")
        || name.eq_ignore_ascii_case("pow")
        || name.eq_ignore_ascii_case("progress")
        || name.eq_ignore_ascii_case("radial-gradient")
        || name.eq_ignore_ascii_case("random")
        || name.eq_ignore_ascii_case("ray")
        || name.eq_ignore_ascii_case("rect")
        || name.eq_ignore_ascii_case("rem")
        || name.eq_ignore_ascii_case("repeat")
        || name.eq_ignore_ascii_case("repeating-conic-gradient")
        || name.eq_ignore_ascii_case("repeating-linear-gradient")
        || name.eq_ignore_ascii_case("repeating-radial-gradient")
        || name.eq_ignore_ascii_case("rgb")
        || name.eq_ignore_ascii_case("rgba")
        || name.eq_ignore_ascii_case("rotate")
        || name.eq_ignore_ascii_case("rotate3d")
        || name.eq_ignore_ascii_case("rotateX")
        || name.eq_ignore_ascii_case("rotateY")
        || name.eq_ignore_ascii_case("rotateZ")
        || name.eq_ignore_ascii_case("round")
        || name.eq_ignore_ascii_case("saturate")
        || name.eq_ignore_ascii_case("scale")
        || name.eq_ignore_ascii_case("scale3d")
        || name.eq_ignore_ascii_case("scaleX")
        || name.eq_ignore_ascii_case("scaleY")
        || name.eq_ignore_ascii_case("scaleZ")
        || name.eq_ignore_ascii_case("sepia")
        || name.eq_ignore_ascii_case("shape")
        || name.eq_ignore_ascii_case("sibling-count")
        || name.eq_ignore_ascii_case("sibling-index")
        || name.eq_ignore_ascii_case("sign")
        || name.eq_ignore_ascii_case("sin")
        || name.eq_ignore_ascii_case("skew")
        || name.eq_ignore_ascii_case("skewX")
        || name.eq_ignore_ascii_case("skewY")
        || name.eq_ignore_ascii_case("sqrt")
        || name.eq_ignore_ascii_case("steps")
        || name.eq_ignore_ascii_case("superellipse")
        || name.eq_ignore_ascii_case("symbols")
        || name.eq_ignore_ascii_case("tan")
        || name.eq_ignore_ascii_case("translate")
        || name.eq_ignore_ascii_case("translate3d")
        || name.eq_ignore_ascii_case("translateX")
        || name.eq_ignore_ascii_case("translateY")
        || name.eq_ignore_ascii_case("translateZ")
        || name.eq_ignore_ascii_case("type")
        || name.eq_ignore_ascii_case("xywh")
}

// find end of declaration (EOF or semicolon) in order to recover
fn advance<'i>(p: &mut Parser<'i>) {
    loop {
        match p.next() {
            Ok(Token::Semicolon) => return,
            // cssparser automatically handles paired delimiters, if we encounter a curly
            // bracket the next token is whatever follows the corresponding closing
            // bracket, which may be a new declaration
            Ok(Token::CurlyBracketBlock) => return,
            Err(e) if e.kind == cssparser::BasicParseErrorKind::EndOfInput => return,
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::filter_style_attribute;
    use crate::UrlRelative;
    use std::{collections::HashSet, sync::LazyLock};

    #[test]
    fn single_declaration() {
        assert_eq!(
            filter_style_attribute(
                "font-style: italic",
                &HashSet::from(["font-style".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "font-style:italic",
        );
    }

    #[test]
    fn terminated_declaration() {
        assert_eq!(
            filter_style_attribute(
                "font-style: italic;",
                &HashSet::from(["font-style".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "font-style:italic",
        );
    }

    #[test]
    fn complex() {
        assert_eq!(
            filter_style_attribute(
                "background: no-repeat center/80% url(\"../img/image.png\");",
                &HashSet::from(["background".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "background:no-repeat center / 80% url(\"../img/image.png\")",
        )
    }

    /// forward-compatible parsing rules should just skip the unknown / contextually invalid at-rule
    #[test]
    fn at_rule() {
        assert_eq!(
            filter_style_attribute(
                "@unsupported { splines: reticulating } color: green",
                &HashSet::from(["color".to_owned(), "splines".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green",
        );
    }

    #[test]
    fn invalid_at_rules() {
        assert_eq!(
            filter_style_attribute(
                "@charset 'utf-8'; color: green",
                &HashSet::from(["color".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green",
        );
        assert_eq!(
            filter_style_attribute(
                "@foo url(https://example.org); color: green",
                &HashSet::from(["color".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green",
        );
        assert_eq!(
            filter_style_attribute(
                "@media screen { color: red }; color: green",
                &HashSet::from(["color".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green",
        );

        assert_eq!(
            filter_style_attribute(
                "@scope (main) { div { color: red } }; color: green",
                &HashSet::from(["color".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green",
        );

        assert_eq!(
            filter_style_attribute(
                "@import url(https://tracker.example/a.css); color: green",
                &HashSet::from(["color".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green",
        );
    }

    #[test]
    fn empty_value() {
        assert_eq!(
            filter_style_attribute(
                "content: ''",
                &HashSet::from(["content".to_owned()]),
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "content:\"\"",
        )
    }

    static ALLOWED: LazyLock<HashSet<String>> = LazyLock::new(|| HashSet::from(["color".to_owned(), "foo".to_owned()]));
    #[test]
    fn multiple() {
        assert_eq!(
            filter_style_attribute(
                "foo: 1; color: green",
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "foo:1;color:green"
        );
    }

    /// https://www.w3.org/TR/CSS21/syndata.html#:~:text=malformed%20declarations
    #[test]
    fn malformed_declarations() {
        let h = &HashSet::from(["color".to_owned()]);
        for decl in [
            "color:green",
            "color:green; color",
            "color:green; color:",
            "color:green; color{;color:maroon}",
        ] {
            assert_eq!(
                filter_style_attribute(decl, h, &UrlRelative::PassThrough, &HashSet::default()),
                "color:green",
                "{}",
                decl,
            );
        }
        // should we also keep track of properties and remove duplicates?
        for decl in [
            "color:red;   color; color:green",
            "color:red;   color:; color:green",
            "color:red;   color{;color:maroon}; color:green",
        ] {
            assert_eq!(
                filter_style_attribute(decl, h, &UrlRelative::PassThrough, &HashSet::default()),
                "color:red;color:green",
                "{}",
                decl,
            );
        }
    }

    #[ignore = "can't recover from such a BadString (servo/rust-cssparser#393)"]
    #[test]
    fn badstring_escaped_newline() {
        assert_eq!(
            filter_style_attribute(
                "foo: '\n'; color: green",
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green"
        );
    }

    #[ignore = "can't recover from such a BadString (servo/rust-cssparser#393)"]
    #[test]
    fn badstring_literal_newline() {
        assert_eq!(
            filter_style_attribute(
                "foo: '
        '; color: green",
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green"
        );
    }

    #[test]
    fn bad_url() {
        assert_eq!(
            filter_style_attribute(
                "foo: url(x'y); color: green",
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "color:green"
        );
    }

    #[test]
    fn nested_relative_url() {
        assert_eq!(
            filter_style_attribute(
                "foo: image-set(url(x)); color: green",
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            r#"foo:image-set(url("x"));color:green"#
        );
        assert_eq!(
            filter_style_attribute(
                "foo: image-set(url(x)); color: green",
                &ALLOWED,
                &UrlRelative::Deny,
                &HashSet::default()
            ),
            "color:green"
        );
        assert_eq!(
            filter_style_attribute(
                r#"foo: image-set("x" 2x, "y" 1x); color: green"#,
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            r#"foo:image-set(url("x") 2x, url("y") 1x);color:green"#
        );
        assert_eq!(
            filter_style_attribute(
                r#"foo: image-set("x" 2x, "y" 1x); color: green"#,
                &ALLOWED,
                &UrlRelative::Deny,
                &HashSet::default()
            ),
            "color:green"
        );
        assert_eq!(
            filter_style_attribute(
                r#"foo: -webkit-image-set("x" 2x, "y" 1x); color: green"#,
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            r#"foo:-webkit-image-set(url("x") 2x, url("y") 1x);color:green"#
        );
        assert_eq!(
            filter_style_attribute(
                r#"foo: -webkit-image-set("x" 2x, "y" 1x); color: green"#,
                &ALLOWED,
                &UrlRelative::Deny,
                &HashSet::default()
            ),
            "color:green"
        );
    }

    #[test]
    fn legacy_color_functions() {
        for style in [
            "foo:rgba(0, 0, 0, 0.5);color:green",
            "foo:hsla(120, 50%, 50%, 0.5);color:green",
        ] {
            assert_eq!(
                &filter_style_attribute(
                    style,
                    &ALLOWED,
                    &UrlRelative::PassThrough,
                    &HashSet::default()
                ),
                style,
            );
        }
    }

    #[test]
    fn unknown_function_drops_only_its_declaration() {
        for style in [
            "foo:unknown(1, 2);color:green",
            "foo:1px unknown(1, 2) 2px;color:green",
            "foo:calc(1px + unknown(1, 2));color:green",
            "foo:image-set(unknown(1, 2));color:green",
            "foo:unknown(1;2);color:green",
        ] {
            assert_eq!(
                &filter_style_attribute(
                    style,
                    &ALLOWED,
                    &UrlRelative::PassThrough,
                    &HashSet::default()
                ),
                "color:green",
                "{style}",
            );
        }
    }

    #[test]
    fn deeply_nested() {
        let mut check = String::from("foo:");
        for _ in 0..100 {
            check.push_str("calc(");
        }
        for _ in 0..100 {
            check.push_str(")");
        }
        assert_eq!(
            &filter_style_attribute(
                &check,
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            "",
        );

        let mut check_not_too_deep = String::from("foo:");
        for _ in 0..10 {
            check_not_too_deep.push_str("calc(");
        }
        for _ in 0..10 {
            check_not_too_deep.push_str(")");
        }
        assert_eq!(
            &filter_style_attribute(
                &check_not_too_deep,
                &ALLOWED,
                &UrlRelative::PassThrough,
                &HashSet::default()
            ),
            &check_not_too_deep,
        );
    }
}
