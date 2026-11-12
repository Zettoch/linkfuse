//! Matching connection names in the data use files without regard to case.
//!
//! The usage file, the history file and the link table compare names in lower case (Unicode),
//! so "Ethernet 3" and "ETHERNET 3" are one connection. Settings in `linkfuse.toml` (switched-off
//! adapters, caps, weights) are matched by [`crate::config`], which ignores ASCII case only.

/// The form of `name` used to compare it: lower case.
pub fn key(name: &str) -> String {
    name.to_lowercase()
}

/// Whether `a` and `b` are the same connection name.
pub fn same(a: &str, b: &str) -> bool {
    a == b || key(a) == key(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_does_not_matter() {
        assert!(same("Ethernet 3", "ETHERNET 3"));
        assert!(same("Ünî", "üNÎ"), "not only ASCII");
        assert!(!same("Ethernet 3", "Ethernet 4"));
        assert_eq!(key("Wi-Fi"), "wi-fi");
    }
}
