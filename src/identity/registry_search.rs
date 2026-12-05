//! A page of a nominative registry searches only fields in the reader's
//! authorized projection. Search traversals also bound nonmatching rows.

use serde::{Deserialize, Serialize, Serializer};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct RegistrySearch {
    text: String,
    folded: String,
}

impl Serialize for RegistrySearch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl TryFrom<String> for RegistrySearch {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text.is_empty()
            || text.len() > 256
            || text.chars().count() > 64
            || text.starts_with(' ')
            || text.ends_with(' ')
            || !text
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '@'))
        {
            return Err("invalid registry search");
        }
        let folded = text.to_lowercase();
        Ok(Self { text, folded })
    }
}

/// The query itself is retained only in the authenticated cursor selection.
/// The folded value is transient and never recorded in the read receipt.
#[derive(Clone, Copy)]
pub(crate) struct RegistryWindow<'a> {
    pub(crate) limit: usize,
    pub(crate) search: Option<&'a RegistrySearch>,
}

impl RegistryWindow<'_> {
    pub(crate) fn scan_limit(self) -> usize {
        if self.search.is_some() {
            256
        } else {
            self.limit
        }
    }

    pub(crate) fn evaluation_time(self) -> Option<String> {
        self.search
            .map(|_| crate::broker_registry::format_time(chrono::Utc::now()))
    }

    pub(crate) fn matches(self, fields: &[&str]) -> bool {
        self.search.is_none_or(|query| {
            fields
                .iter()
                .any(|field| field.to_lowercase().contains(&query.folded))
        })
    }
}

impl From<usize> for RegistryWindow<'_> {
    fn from(limit: usize) -> Self {
        Self {
            limit,
            search: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_search_accepts_only_bounded_printable_terms_and_preserves_cursor_binding() {
        for invalid in [
            "",
            " 12",
            "12 ",
            "slash/path",
            "a\tb",
            "a\u{200b}b",
            "%",
            &"é".repeat(65),
        ] {
            assert!(RegistrySearch::try_from(invalid.to_owned()).is_err());
        }
        let query = RegistrySearch::try_from("Équipe 4-A_B.C@D".to_owned()).unwrap();
        let window = RegistryWindow {
            limit: 3,
            search: Some(&query),
        };
        assert_eq!(serde_json::to_value(&query).unwrap(), "Équipe 4-A_B.C@D");
        assert!(window.matches(&["équipe 4-a_b.c@d2"]));
        assert_eq!(window.scan_limit(), 256);
        assert_eq!(RegistryWindow::from(3).scan_limit(), 3);
    }
}
