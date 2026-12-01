//! Tokenizer for the redsocks.conf format (port of `gettoken` in parser.c).
//!
//! It recognises these token classes:
//! * `"quoted strings"` with the escapes `\n \t \r \\ \' \"`
//! * numbers and IPs/netmasks: a digit followed by digits, `.`, or `/digit`
//! * words: a letter followed by alphanumerics, `_`, `.`, `-`
//! * punctuation `{ } = ;`
//!
//! `// line` and `/* block */` comments are skipped.

use super::ConfigError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    Word(String),
    LBrace,
    RBrace,
    Eq,
    Semi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub tok: Tok,
    pub line: u32,
}

pub fn tokenize(src: &str) -> Result<Vec<Token>, ConfigError> {
    let s = src.as_bytes();
    let mut i = 0;
    let mut line = 1u32;
    let mut out = Vec::new();
    let err = |line, msg: &str| Err(ConfigError::new(line, msg));

    while i < s.len() {
        let c = s[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let start_line = line;
        let mut push = |tok| out.push(Token { tok, line: start_line });

        match c {
            b'/' if s.get(i + 1) == Some(&b'/') => {
                while i < s.len() && s[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if s.get(i + 1) == Some(&b'*') => {
                i += 2;
                loop {
                    if i + 1 >= s.len() {
                        return err(start_line, "unterminated comment");
                    }
                    if s[i] == b'*' && s[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    if s[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            b'{' | b'}' | b'=' | b';' => {
                push(match c {
                    b'{' => Tok::LBrace,
                    b'}' => Tok::RBrace,
                    b'=' => Tok::Eq,
                    _ => Tok::Semi,
                });
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut buf = Vec::new();
                loop {
                    let Some(&ch) = s.get(i) else {
                        return err(start_line, "unterminated string");
                    };
                    match ch {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            let esc = match s.get(i + 1) {
                                Some(b'n') => b'\n',
                                Some(b't') => b'\t',
                                Some(b'r') => b'\r',
                                Some(b'\\') => b'\\',
                                Some(b'\'') => b'\'',
                                Some(b'"') => b'"',
                                None => return err(start_line, "unterminated string"),
                                Some(_) => return err(line, "unknown escaped char after \\"),
                            };
                            buf.push(esc);
                            i += 2;
                        }
                        _ => {
                            if ch == b'\n' {
                                line += 1;
                            }
                            buf.push(ch);
                            i += 1;
                        }
                    }
                }
                let word =
                    String::from_utf8(buf).map_err(|_| ConfigError::new(start_line, "string is not valid UTF-8"))?;
                push(Tok::Word(word));
            }
            c if c.is_ascii_digit() => {
                let begin = i;
                while i < s.len() {
                    let ch = s[i];
                    let netmask = ch == b'/' && s.get(i + 1).is_some_and(u8::is_ascii_digit);
                    if ch.is_ascii_digit() || ch == b'.' || netmask {
                        i += 1;
                    } else if ch == b'/' && !matches!(s.get(i + 1), Some(b'/' | b'*')) {
                        return err(line, "unexpected char");
                    } else {
                        break;
                    }
                }
                push(Tok::Word(src[begin..i].to_string()));
            }
            c if c.is_ascii_alphabetic() => {
                let begin = i;
                while i < s.len() && (s[i].is_ascii_alphanumeric() || matches!(s[i], b'_' | b'.' | b'-')) {
                    i += 1;
                }
                push(Tok::Word(src[begin..i].to_string()));
            }
            _ => return err(line, "unexpected char"),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(src: &str) -> Vec<Tok> {
        tokenize(src).unwrap().into_iter().map(|t| t.tok).collect()
    }

    fn w(s: &str) -> Tok {
        Tok::Word(s.into())
    }

    #[test]
    fn basic_tokens() {
        assert_eq!(
            words("base { log_debug = off; ip = 10.0.0.0/8; }"),
            vec![
                w("base"),
                Tok::LBrace,
                w("log_debug"),
                Tok::Eq,
                w("off"),
                Tok::Semi,
                w("ip"),
                Tok::Eq,
                w("10.0.0.0/8"),
                Tok::Semi,
                Tok::RBrace
            ]
        );
    }

    #[test]
    fn comments_and_lines() {
        let toks = tokenize("// c1\n/* multi\nline */ a // tail\n b 1// x\n").unwrap();
        assert_eq!(
            toks,
            vec![Token { tok: w("a"), line: 3 }, Token { tok: w("b"), line: 4 }, Token { tok: w("1"), line: 4 },]
        );
    }

    #[test]
    fn quoted_escapes() {
        assert_eq!(words(r#""a\tb\\c\"d" "file:/x y""#), vec![w("a\tb\\c\"d"), w("file:/x y")]);
        let e = tokenize("\n\"bad \\q\"").unwrap_err();
        assert_eq!(e.to_string(), "file parsing error at line 2: unknown escaped char after \\");
    }

    #[test]
    fn idents_with_dashes() {
        assert_eq!(words("http-connect proxy.example.com"), vec![w("http-connect"), w("proxy.example.com")]);
    }

    #[test]
    fn unexpected_char() {
        let e = tokenize("a\n:").unwrap_err();
        assert_eq!(e.line, 2);
        assert!(tokenize("\"open").is_err());
        assert!(tokenize("/* open").is_err());
    }
}
