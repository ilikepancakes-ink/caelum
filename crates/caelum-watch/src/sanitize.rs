//! Folding text to what the watch font can draw: printable ASCII and
//! Cyrillic letters. Smart punctuation becomes its ASCII neighbour,
//! accented Latin letters lose their accents, and anything else —
//! emoji, other scripts, control characters — is dropped, because a
//! missing glyph on the watch would be a blank box in the middle of a
//! name. Whitespace runs become one space, and the ends are trimmed,
//! so a preview does not start or end with a gap.
//!
//! The phone sanitises everything it sends, and cuts it to the
//! budget the protocol gives that field. The watch treats what it
//! receives as untrusted all the same and draws only printable
//! characters, whatever arrived.

/// Writes `input` folded to the watch font into `out`, cut to fit on
/// a character boundary, and answers how many bytes it wrote. The
/// budget is the buffer's length, so a name cut to 48 bytes is a
/// 48-byte buffer. A character that does not fit whole is left out
/// with everything after it, rather than split; a space that would
/// end the text is left out too.
pub fn sanitize_into(input: &str, out: &mut [u8]) -> usize {
    let mut len = 0;
    let mut pending_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            // Remembered rather than written, so runs collapse and
            // neither end of the result is a space.
            pending_space = len > 0;
            continue;
        }
        let mut folded = [0u8; 8];
        let folded_len = fold(ch, &mut folded);
        if folded_len == 0 {
            continue;
        }
        let space = usize::from(pending_space);
        if len + space + folded_len > out.len() {
            break;
        }
        if pending_space {
            out[len] = b' ';
            len += 1;
            pending_space = false;
        }
        out[len..len + folded_len].copy_from_slice(&folded[..folded_len]);
        len += folded_len;
    }
    len
}

/// The same, as a `String` cut to `budget` bytes, for the phone.
#[cfg(feature = "std")]
pub fn sanitize(input: &str, budget: usize) -> std::string::String {
    let mut buffer = std::vec![0u8; budget];
    let len = sanitize_into(input, &mut buffer);
    buffer.truncate(len);
    // What sanitize_into writes is whole characters by construction.
    std::string::String::from_utf8(buffer).unwrap_or_default()
}

/// Cuts text that is already fit for the watch to a byte budget, on a
/// character boundary. For a name or preview that was sanitised when
/// it was stored and only needs shortening now.
pub fn cut_to_budget(text: &str, budget: usize) -> &str {
    if text.len() <= budget {
        return text;
    }
    let mut end = budget;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One character as the watch draws it, written into `out`: nothing
/// for a character to drop, one byte for most, and up to four for a
/// Cyrillic letter or a letter that folds to two, such as ß to ss.
fn fold(ch: char, out: &mut [u8; 8]) -> usize {
    let replacement: &str = match ch {
        // Printable ASCII is already what the font draws.
        ' '..='~' => return write_char(ch, out),
        // Cyrillic letters, which the font has.
        '\u{0401}' | '\u{0451}' | '\u{0410}'..='\u{044f}' => return write_char(ch, out),
        // Quotes, dashes and the like, as their ASCII neighbours.
        '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' | '\u{2032}' | '\u{02bc}' => "'",
        '\u{201c}' | '\u{201d}' | '\u{201e}' | '\u{00ab}' | '\u{00bb}' | '\u{2033}' => "\"",
        '\u{2010}'..='\u{2015}' | '\u{2212}' => "-",
        '\u{2026}' => "...",
        '\u{2022}' => "*",
        '\u{00b7}' => ".",
        // Full-width ASCII, as ASCII.
        '\u{ff01}'..='\u{ff5e}' => {
            return write_char(char::from_u32(ch as u32 - 0xfee0).unwrap_or('?'), out);
        }
        // Accented Latin letters, without their accents. A name keeps
        // its shape, which dropping the letter would not.
        'à'..='å' | 'ā' | 'ă' | 'ą' => "a",
        'À'..='Å' | 'Ā' | 'Ă' | 'Ą' => "A",
        'æ' => "ae",
        'Æ' => "AE",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => "C",
        'ď' | 'đ' | 'ð' => "d",
        'Ď' | 'Đ' | 'Ð' => "D",
        'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'È'..='Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => "E",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => "G",
        'ĥ' | 'ħ' => "h",
        'Ĥ' | 'Ħ' => "H",
        'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'Ì'..='Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' | 'İ' => "I",
        'ĵ' => "j",
        'Ĵ' => "J",
        'ķ' => "k",
        'Ķ' => "K",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'Ĺ' | 'Ļ' | 'Ľ' | 'Ŀ' | 'Ł' => "L",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'Ñ' | 'Ń' | 'Ņ' | 'Ň' => "N",
        'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'Ò'..='Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' => "O",
        'œ' => "oe",
        'Œ' => "OE",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'Ŕ' | 'Ŗ' | 'Ř' => "R",
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => "s",
        'Ś' | 'Ŝ' | 'Ş' | 'Š' | 'Ș' => "S",
        'ß' => "ss",
        'ẞ' => "SS",
        'ţ' | 'ť' | 'ŧ' | 'ț' => "t",
        'Ţ' | 'Ť' | 'Ŧ' | 'Ț' => "T",
        'þ' => "th",
        'Þ' => "TH",
        'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'Ù'..='Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => "U",
        'ŵ' => "w",
        'Ŵ' => "W",
        'ý' | 'ÿ' | 'ŷ' => "y",
        'Ý' | 'Ŷ' | 'Ÿ' => "Y",
        'ź' | 'ż' | 'ž' => "z",
        'Ź' | 'Ż' | 'Ž' => "Z",
        // Everything else — emoji, other scripts, combining marks
        // whose letter has already been written, control characters —
        // is dropped.
        _ => return 0,
    };
    out[..replacement.len()].copy_from_slice(replacement.as_bytes());
    replacement.len()
}

fn write_char(ch: char, out: &mut [u8; 8]) -> usize {
    ch.encode_utf8(out).len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folded(input: &str, budget: usize) -> std::string::String {
        let mut buffer = std::vec![0u8; budget];
        let len = sanitize_into(input, &mut buffer);
        std::string::String::from_utf8(buffer[..len].to_vec()).unwrap()
    }

    #[test]
    fn smart_punctuation_folds_to_ascii() {
        assert_eq!(
            folded("“Hello,” she said… it’s fine — really–yes", 80),
            "\"Hello,\" she said... it's fine - really-yes"
        );
        assert_eq!(folded("«bonjour» • item·one", 80), "\"bonjour\" * item.one");
    }

    #[test]
    fn accents_fold_and_emoji_drop() {
        assert_eq!(
            folded("Renée 🎉 straße Æsop œuvre", 80),
            "Renee strasse AEsop oeuvre"
        );
        assert_eq!(folded("e\u{301}clair", 80), "eclair");
        assert_eq!(folded("Ｈｅｌｌｏ！", 80), "Hello!");
    }

    #[test]
    fn cyrillic_stays() {
        assert_eq!(folded("Привет, Ёлка!", 80), "Привет, Ёлка!");
    }

    #[test]
    fn whitespace_collapses_and_trims() {
        assert_eq!(folded("  hello \n\t  world \r\n", 80), "hello world");
        assert_eq!(folded("a\u{00a0}b", 80), "a b");
        assert_eq!(folded("   ", 80), "");
        assert_eq!(folded("", 80), "");
    }

    #[test]
    fn the_budget_cuts_on_a_character_boundary() {
        // Each Cyrillic letter is two bytes; a five-byte budget holds
        // two of them and not half of the third.
        assert_eq!(folded("Привет", 5), "Пр");
        assert_eq!(folded("hello world", 5), "hello");
        // A space that would end the text is left out.
        assert_eq!(folded("hello world", 6), "hello");
        assert_eq!(folded("hello world", 7), "hello w");
        assert_eq!(folded("hello", 0), "");
        // A folded character that does not fit whole is left out.
        assert_eq!(folded("a…b", 3), "a");
        assert_eq!(folded("a…b", 4), "a...");
    }

    #[test]
    fn cut_to_budget_respects_boundaries() {
        assert_eq!(cut_to_budget("Привет", 5), "Пр");
        assert_eq!(cut_to_budget("hello", 48), "hello");
        assert_eq!(cut_to_budget("hello", 0), "");
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_string_helper_agrees() {
        assert_eq!(sanitize("“Привет” 🎉", 80), "\"Привет\"");
        assert_eq!(sanitize("Привет", 5), "Пр");
    }
}
