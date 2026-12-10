//! Cleaning the text the broker sends before the tile shows it (section 3.4): the broker writes it from its own
//! wording, and the tile still drops control and format characters and cuts it to the contract's lengths, so no
//! text can reshape the secure desktop or hide words in it. The same rule as the QR sign-in tile.

/// Every character of Unicode general category Cf (format), as of Unicode 16.0: bidirectional marks, embeddings,
/// overrides, and isolates; zero-width spaces and joiners; the soft hyphen; invisible math operators; interlinear
/// annotation; prepended number signs; and the tag characters.
const FORMAT: &[(char, char)] = &[
    ('\u{00ad}', '\u{00ad}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061c}', '\u{061c}'),
    ('\u{06dd}', '\u{06dd}'),
    ('\u{070f}', '\u{070f}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08e2}', '\u{08e2}'),
    ('\u{180e}', '\u{180e}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{202a}', '\u{202e}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206f}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
    ('\u{110bd}', '\u{110bd}'),
    ('\u{110cd}', '\u{110cd}'),
    ('\u{13430}', '\u{1343f}'),
    ('\u{1bca0}', '\u{1bca3}'),
    ('\u{1d173}', '\u{1d17a}'),
    ('\u{e0001}', '\u{e0001}'),
    ('\u{e0020}', '\u{e007f}'),
];

fn is_format(ch: char) -> bool {
    FORMAT.iter().any(|&(lo, hi)| (lo..=hi).contains(&ch))
}

/// Removes control (Cc) and format (Cf) characters, collapses whitespace, and cuts to `max` characters, so text from
/// the broker cannot reshape the screen or hide text in it.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut last_space = true;
    for ch in s.chars() {
        if is_format(ch) {
            continue;
        }
        let ch = if ch.is_control() || ch.is_whitespace() { ' ' } else { ch };
        if ch == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if count == max {
            break;
        }
        out.push(ch);
        count += 1;
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_become_spaces_and_runs_collapse() {
        assert_eq!(clean("Sent\r\n\tto  IT.\u{0007}", 200), "Sent to IT.");
    }

    #[test]
    fn every_format_character_is_dropped() {
        for &(lo, hi) in FORMAT {
            for c in [lo, hi] {
                assert_eq!(clean(&format!("a{c}b"), 10), "ab", "U+{:04X}", c as u32);
            }
        }
        assert_eq!(clean("IT \u{202e}deviorppa\u{202c} \u{200b}x", 50), "IT deviorppa x");
        assert!(FORMAT.windows(2).all(|w| w[0].1 < w[1].0) && FORMAT.iter().all(|r| r.0 <= r.1));
    }

    #[test]
    fn text_is_cut_to_the_limit_in_characters() {
        let long = "\u{00e9}".repeat(500);
        assert_eq!(clean(&long, 200).chars().count(), 200);
        assert_eq!(clean("abc   ", 200), "abc");
    }
}
