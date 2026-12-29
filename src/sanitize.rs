/// Strip ANSI CSI, OSC, and raw ASCII/Unicode control sequences from untrusted
/// network errors, server strings, and memos before printing.
pub fn sanitize_untrusted_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                b'[' => {
                    i += 1;
                    while i < bytes.len() {
                        let b = bytes[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&b) {
                            break;
                        }
                    }
                }
                // OSC sequence: ESC ] ... BEL (0x07) or ST (ESC \)
                b']' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                // DCS, SOS, PM, APC sequences terminated by ST (ESC \)
                b'P' | b'X' | b'^' | b'_' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                // Other ESC sequence: advance by full UTF-8 scalar so `i` stays on a char boundary.
                _ => {
                    if let Some(ch) = input[i..].chars().next() {
                        i += ch.len_utf8();
                    } else {
                        break;
                    }
                }
            }
            // Ensure `i` is always aligned to a UTF-8 char boundary after any byte-level escape scan.
            while i < bytes.len() && !input.is_char_boundary(i) {
                i += 1;
            }
            continue;
        }

        while i < bytes.len() && !input.is_char_boundary(i) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();

        if ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if ch.is_control() || is_bidi_or_invisible_control(ch) {
            // Drop raw control characters (C0/C1/DEL/Bidi overrides)
        } else {
            out.push(ch);
        }
    }

    out
}

fn is_bidi_or_invisible_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
    )
}
