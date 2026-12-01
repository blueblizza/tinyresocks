//! Groups tokens into `name { key = value; ... }` sections.
//!
//! As in redsocks, `=` is optional noise between key and value, and a
//! statement is terminated by `;`.

use super::ConfigError;
use super::lexer::{Tok, Token};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub line: u32,
    /// Line of the closing `}`; errors found while validating the section point here.
    pub end_line: u32,
    pub entries: Vec<Entry>,
}

pub fn parse(tokens: &[Token]) -> Result<Vec<Section>, ConfigError> {
    let mut sections = Vec::new();
    let mut section_name: Option<(String, u32)> = None;
    let mut current: Option<Section> = None;
    let mut key: Option<(String, u32)> = None;
    let mut value: Option<String> = None;
    let mut last_line = 1;

    for t in tokens {
        last_line = t.line;
        let err = |msg: String| Err(ConfigError::new(t.line, msg));
        match &t.tok {
            Tok::LBrace => {
                if current.is_some() {
                    return err("section-in-section is invalid".into());
                }
                let Some((name, line)) = section_name.take() else {
                    return err("expected token before ``{''".into());
                };
                current = Some(Section { name, line, end_line: line, entries: Vec::new() });
            }
            Tok::RBrace => {
                let Some(mut sec) = current.take() else {
                    return err("can't close non-opened section".into());
                };
                if let Some((k, _)) = &key {
                    return err(format!("stale key_token <{k}>, `;` is missing"));
                }
                sec.end_line = t.line;
                sections.push(sec);
            }
            Tok::Eq => {
                if current.is_none() {
                    return err("assignment used outside of any section".into());
                }
                if key.is_none() {
                    return err("assignment used without key".into());
                }
            }
            Tok::Semi => {
                let Some(sec) = current.as_mut() else {
                    return err("assignment termination outside of any section".into());
                };
                match (key.take(), value.take()) {
                    (Some((k, _)), None) => return err(format!("assignment has only key <{k}> but no value")),
                    (Some((key, line)), Some(value)) => sec.entries.push(Entry { key, value, line }),
                    (None, _) => {} // empty statement
                }
            }
            Tok::Word(word) => {
                if current.is_none() && section_name.is_none() {
                    section_name = Some((word.clone(), t.line));
                } else if current.is_some() && key.is_none() {
                    key = Some((word.clone(), t.line));
                } else if current.is_some() && value.is_none() {
                    value = Some(word.clone());
                } else {
                    return err(format!(
                        "invalid token order: key_token={}, value_token={}, next token={}",
                        key.as_ref().map_or("(null)", |k| k.0.as_str()),
                        value.as_deref().unwrap_or("(null)"),
                        word
                    ));
                }
            }
        }
    }

    if current.is_some() {
        return Err(ConfigError::new(last_line, "unclosed section"));
    }
    if section_name.is_some() {
        return Err(ConfigError::new(last_line, "stale section_token"));
    }
    Ok(sections)
}

#[cfg(test)]
mod tests {
    use super::super::lexer::tokenize;
    use super::*;

    fn p(src: &str) -> Result<Vec<Section>, ConfigError> {
        parse(&tokenize(src)?)
    }

    #[test]
    fn sections() {
        let secs = p("base {\n a = 1;\n b \"x y\";\n}\nredsocks { }").unwrap();
        assert_eq!(secs.len(), 2);
        assert_eq!(secs[0].name, "base");
        assert_eq!(secs[0].end_line, 4);
        assert_eq!(
            secs[0].entries,
            vec![
                Entry { key: "a".into(), value: "1".into(), line: 2 },
                Entry { key: "b".into(), value: "x y".into(), line: 3 },
            ]
        );
        assert_eq!(secs[1].name, "redsocks");
        assert!(secs[1].entries.is_empty());
    }

    #[test]
    fn errors() {
        let msg = |src| p(src).unwrap_err().to_string();
        assert_eq!(msg("a { b { } }"), "file parsing error at line 1: section-in-section is invalid");
        assert_eq!(msg("{ }"), "file parsing error at line 1: expected token before ``{''");
        assert_eq!(msg("}"), "file parsing error at line 1: can't close non-opened section");
        assert_eq!(msg("a = b;"), "file parsing error at line 1: assignment used outside of any section");
        assert_eq!(msg("s {\n k;\n}"), "file parsing error at line 2: assignment has only key <k> but no value");
        assert_eq!(
            msg("s { a b c; }"),
            "file parsing error at line 1: invalid token order: key_token=a, value_token=b, next token=c"
        );
        assert_eq!(msg("s {\n a = 1;\n"), "file parsing error at line 2: unclosed section");
        assert_eq!(msg("s"), "file parsing error at line 1: stale section_token");
    }
}
