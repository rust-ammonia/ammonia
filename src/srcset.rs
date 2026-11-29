// https://html.spec.whatwg.org/#parse-a-srcset-attribute

fn skip_whitespace_and_commas(position: &mut std::str::Chars<'_>) {
    while let Some('\t' | '\n' | '\x0c' | '\r' | ' ' | ',') = position.clone().next() {
        let _ = position.next();
    }
}

fn skip_ascii_whitespace(position: &mut std::str::Chars<'_>) {
    while let Some('\t' | '\n' | '\x0c' | '\r' | ' ') = position.clone().next() {
        let _ = position.next();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    InDescriptor,
    AfterDescriptor,
    InParens,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ImageSource {
    pub url: String,
    pub width: Option<u64>,
    pub density: Option<f64>,
}

pub fn parse(input: &str) -> Vec<ImageSource> {
    // 1. Let `input` be the value passed to this algorithm.

    // 2. Let `position` be a pointer into `input`, initially pointing at the start of the string.
    let mut position = input.chars();

    // 3. Let `candidates` be an initially empty source set.
    let mut candidates = Vec::new();

    loop {
        // 4. *Splitting loop:* Collect a sequence of code points that are ASCII whitespace or U+002C
        // COMMA characters from `input` given `position`. If any U+002C COMMA characters were collected,
        // that is a parse error.
        skip_whitespace_and_commas(&mut position);

        // 5. If `position` is past the end of `input`, return `candidates`.
        if position.as_str().is_empty() {
            break;
        }

        // 6. Collect a sequence of code points that are not ASCII whitespace from `input` given
        // `position`, and let `url` be the result.
        let mut url: String = position
            .clone()
            .take_while(|c| !c.is_ascii_whitespace())
            .collect();
        position = position.as_str()[url.len()..].chars();

        // 7. Let `descriptors` be a new empty list.
        let mut descriptors = Vec::new();

        // 8. If `url` ends with U+002C (,):
        if url.ends_with(',') {
            // 8.1. Remove all trailing U+002C COMMA characters from `url`. If this removed more
            // than one character, that is a parse error.
            while url.ends_with(',') {
                let _ = url.pop();
            }
        } else {
            // 8.1. *Descriptor* tokenizer: Skip ASCII whitespace within `input` given `position`.
            skip_ascii_whitespace(&mut position);
            // 8.2. Let `current descriptor` be the empty string.
            let mut current_descriptor = String::new();
            // 8.3. Let `state` be `in descriptor`.
            let mut state = State::InDescriptor;
            // 8.4. Let `c` be the character at `position`. Do the following depending on the
            // value of state. For the purpose of this step, "EOF" is a special character
            // representing that position is past the end of input.
            loop {
                match state {
                    State::InDescriptor => {
                        match position.next() {
                            Some(c) if c.is_ascii_whitespace() => {
                                // If `current descriptor` is not empty, append
                                // `current descriptor` to `descriptors` and let `current descriptor`
                                // be the empty string. Set state to after descriptor.
                                if !current_descriptor.is_empty() {
                                    descriptors.push(current_descriptor);
                                    current_descriptor = String::new();
                                }
                                state = State::AfterDescriptor;
                            }
                            Some(',') => {
                                // Advance position to the next character in input. If current
                                // descriptor is not empty, append current descriptor to
                                // descriptors. Jump to the step labeled descriptor parser.
                                if !current_descriptor.is_empty() {
                                    descriptors.push(current_descriptor);
                                }
                                break;
                            }
                            Some(c @ '(') => {
                                // Append c to current descriptor. Set state to in parens.
                                current_descriptor.push(c);
                                state = State::InParens;
                            }
                            None => {
                                // If current descriptor is not empty, append current descriptor to descriptors. Jump to the step labeled descriptor parser.
                                if !current_descriptor.is_empty() {
                                    descriptors.push(current_descriptor);
                                }
                                break;
                            }
                            Some(c) => {
                                // Append c to current descriptor.
                                current_descriptor.push(c);
                            }
                        }
                    }
                    State::InParens => {
                        match position.next() {
                            Some(c @ ')') => {
                                // Append `c` to `current descriptor`. Set `state` to `in
                                // descriptor`.
                                current_descriptor.push(c);
                                state = State::InDescriptor;
                            }
                            None => {
                                // Append `current descriptor` to `descriptors`. Jump to the step
                                // labeled `descriptor parser`.
                                descriptors.push(current_descriptor);
                                break;
                            }
                            Some(c) => {
                                // Append `c` to `current descriptor`.
                                current_descriptor.push(c);
                            }
                        }
                    }
                    State::AfterDescriptor => {
                        let position_cloned = position.clone();
                        match position.next() {
                            Some(c) if c.is_ascii_whitespace() => {
                                // Stay in this state.
                            }
                            None => {
                                // Jump to the step labeled `descriptor parser`.
                                break;
                            }
                            Some(_) => {
                                // Set `state` to `in descriptor`. Set `position` to the previous
                                // character in `input`.
                                state = State::InDescriptor;
                                position = position_cloned;
                            }
                        }
                    }
                }
                // Advance position to the next character in input. Repeat this step.
            }
        }
        // 9. Descriptor parser: Let `error` be `no`.
        let mut error = false;
        // 10. Let `width` be `absent`.
        let mut width = None;
        // 11. Let `density` be `absent`.
        let mut density = None;
        // 12. Let `future-compat-h` be `absent`.
        let mut future_compat_h = None;
        // 13. For each `descriptor` in `descriptors`, run the appropriate set of steps from
        // the following list:
        for descriptor in descriptors {
            if descriptor.ends_with('w')
                && descriptor[..descriptor.len() - 1].parse::<u64>().is_ok()
            {
                // If the descriptor consists of a valid non-negative integer followed by a U+0077
                // LATIN SMALL LETTER W character

                // If the user agent does not support the sizes attribute, let error be yes.
                // (Skipped, because we don't know if it does or not.)

                // If `width` and `density` are not both `absent`, then let `error` be yes.
                if width.is_some() || density.is_some() {
                    error = true;
                }

                // Apply the rules for parsing non-negative integers to the `descriptor`.
                // If the result is 0, let `error` be yes. Otherwise, let `width` be the result.
                let new_width = descriptor[..descriptor.len() - 1]
                    .parse::<u64>()
                    .unwrap_or(0);
                if new_width == 0 {
                    error = true;
                } else {
                    width = Some(new_width);
                }
            } else if descriptor.ends_with('x')
                && descriptor[..descriptor.len() - 1].parse::<f64>().is_ok()
            {
                // If the `descriptor` consists of a valid floating-point number followed by a
                // U+0078 LATIN SMALL LETTER X character

                // If `width`, `density` and `future-compat-h` are not all absent, then let error
                // be yes.
                if width.is_some() || density.is_some() || future_compat_h.is_some() {
                    error = true;
                }

                // Apply the rules for parsing floating-point number values to the `descriptor`.
                // If the result is less than 0, let `error` be yes. Otherwise, let `density` be
                // the result.
                let new_density = descriptor[..descriptor.len() - 1]
                    .parse::<f64>()
                    .unwrap_or(-1.0);
                if new_density < 0.0 {
                    error = true;
                } else {
                    density = Some(new_density);
                }
            } else if descriptor.ends_with('h')
                && descriptor[..descriptor.len() - 1].parse::<u64>().is_ok()
            {
                // If `future-compat-h` and `density` are not both absent, then let `error` be yes.
                if future_compat_h.is_some() || density.is_some() {
                    error = true;
                }

                // Apply the rules for parsing non-negative integers to the `descriptor`. If the
                // result is 0, let `error` be yes. Otherwise, let `future-compat-h` be the result.
                let new_height = descriptor[..descriptor.len() - 1]
                    .parse::<u64>()
                    .unwrap_or(0);
                if new_height == 0 {
                    error = true;
                } else {
                    future_compat_h = Some(new_height);
                }
            } else {
                // Anything else
                // Let `error` be yes.
                error = true;
            }
        }
        if future_compat_h.is_some() && width.is_none() {
            // If `future-compat-h` is not `absent` and `width` is `absent`, let `error` be yes.
            error = true;
        }
        // If `error` is still no, then append a new image source to `candidates` whose URL is
        // `url`, associated with a width `width` if not absent and a pixel density `density` if
        // not `absent`. Otherwise, there is a parse error.
        if !error {
            candidates.push(ImageSource {
                url,
                width,
                density,
            });
        }
    }

    candidates
}

#[cfg(test)]
mod tests {
    use super::{parse, ImageSource};

    macro_rules! make_tests {
        ($((name: $name:ident, srcset: $srcset:expr, sources: [$({url: $url:expr, width: $width:expr, density: $density:expr$(,)*}),*$(,)*]$(,)*)),*$(,)*) => {
            $(
                #[test]
                fn $name() {
                    assert_eq!(parse($srcset), vec![
                        $(
                            ImageSource {
                                url: $url.into(),
                                width: $width,
                                density: $density,
                            },
                        )*
                    ]);
                }
            )*
        }
    }

    make_tests! {
        (
            name: empty,
            srcset: "",
            sources: [],
        ),
        (
            name: basic,
            srcset: "basic",
            sources: [
                { url: "basic", width: None, density: None },
            ],
        ),
        (
            name: basic_2x,
            srcset: "basic 2x",
            sources: [
                { url: "basic", width: None, density: Some(2.0) },
            ],
        ),
        (
            name: double_2x,
            srcset: "one 2x,two 2x",
            sources: [
                { url: "one", width: None, density: Some(2.0) },
                { url: "two", width: None, density: Some(2.0) },
            ],
        ),
        (
            name: double_js_2x,
            srcset: "javascript:evil 1x,https://good 2x",
            sources: [
                { url: "javascript:evil", width: None, density: Some(1.0) },
                { url: "https://good", width: None, density: Some(2.0) },
            ],
        ),
        (
            name: double_js_strange_spacing_2x,
            srcset: "javascript:evil 1x ,https://good 2x",
            sources: [
                { url: "javascript:evil", width: None, density: Some(1.0) },
                { url: "https://good", width: None, density: Some(2.0) },
            ],
        ),
        (
            name: double_good_strange_spacing_2x,
            srcset: " https://good, https://good2  2x",
            sources: [
                { url: "https://good", width: None, density: None },
                { url: "https://good2", width: None, density: Some(2.0) },
            ],
        ),
        (
            name: double_good_stranger_spacing_2x,
            srcset: "https://good , https://good2 2x",
            sources: [
                { url: "https://good", width: None, density: None },
                { url: "https://good2", width: None, density: Some(2.0) },
            ],
        ),
        (
            name: weird_commas,
            srcset: "one,two 1x,three 3x",
            sources: [
                // yes, this is weird, but look at the data uri examples in
                // https://github.com/servo/servo/blob/8db99eec279fd099b9df94a26aabfeb0fc560786/tests/wpt/tests/html/semantics/embedded-content/the-img-element/srcset/parse-a-srcset-attribute.html
                { url: "one,two", width: None, density: Some(1.0) },
                { url: "three", width: None, density: Some(3.0) },
            ],
        ),
        (
            name: parens_example,
            srcset: "data:,a ((( , data:,b 1x, ), data:,c",
            sources: [
                { url: "data:,c", width: None, density: None },
            ],
        ),
        (
            name: backslashes_example,
            srcset: r"data:,a \,data:;\,b, data:,c",
            sources: [
                { url: r"data:;\,b", width: None, density: None },
                { url: r"data:,c", width: None, density: None },
            ],
        ),
    }
}
