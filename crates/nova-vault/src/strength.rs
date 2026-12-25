//! Local password strength scoring (0-4). No network, no dictionaries on
//! disk — heuristics: length, character classes, common-password list,
//! repeats/sequences.

/// A small built-in list of the most common passwords (top ~60). A
/// complete rockyou check would ship the whole list; for a strength meter
/// the top offenders catch 90% of real-world weakness.
const COMMON: &[&str] = &[
    "123456",
    "password",
    "123456789",
    "12345678",
    "12345",
    "qwerty",
    "1234567890",
    "1234567",
    "111111",
    "123123",
    "abc123",
    "1234",
    "password1",
    "iloveyou",
    "000000",
    "qwerty123",
    "1q2w3e4r",
    "admin",
    "qwertyuiop",
    "654321",
    "555555",
    "lovely",
    "7777777",
    "888888",
    "princess",
    "dragon",
    "sunshine",
    "master",
    "monkey",
    "shadow",
    "football",
    "baseball",
    "letmein",
    "welcome",
    "login",
    "solo",
    "flower",
    "hottie",
    "loveme",
    "zaq12wsx",
    "password123",
    "trustno1",
    "batman",
    "superman",
    "michael",
    "jordan",
    "hunter2",
    "passw0rd",
    "p@ssw0rd",
    "india123",
    "123india",
    "keral@123",
];

/// Score a password 0-4.
pub fn score(password: &str) -> u8 {
    if password.is_empty() {
        return 0;
    }
    if COMMON.iter().any(|c| password.eq_ignore_ascii_case(c)) {
        return 0;
    }
    let lower = password.chars().any(|c| c.is_ascii_lowercase());
    let upper = password.chars().any(|c| c.is_ascii_uppercase());
    let digit = password.chars().any(|c| c.is_ascii_digit());
    let symbol = password.chars().any(|c| !c.is_alphanumeric());
    let classes = [lower, upper, digit, symbol].iter().filter(|b| **b).count();

    let len = password.chars().count();
    // Sequences ("abcd", "1234") and repeats ("aaaa") weaken.
    let sequential = has_sequence(password);
    let repeated = password.chars().count() > 3
        && password.chars().zip(password.chars().skip(1)).all(|(a, b)| a == b);

    let mut s: u8 = match len {
        0..=5 => 0,
        6..=7 => 1,
        8..=11 => 2,
        12..=15 => 3,
        _ => 4,
    };
    // Long but single-class: cap at 2.
    if classes == 1 {
        s = s.min(2);
    }
    // Boost for diversity.
    if classes >= 3 && len >= 10 {
        s = (s + 1).min(4);
    }
    // Penalties.
    if sequential {
        s = s.saturating_sub(1);
    }
    if repeated {
        s = 0;
    }
    s
}

fn has_sequence(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    if chars.len() < 4 {
        return false;
    }
    for w in chars.windows(4) {
        let asc = (w[1] as i32 - w[0] as i32 == 1)
            && (w[2] as i32 - w[1] as i32 == 1)
            && (w[3] as i32 - w[2] as i32 == 1);
        let desc = (w[0] as i32 - w[1] as i32 == 1)
            && (w[1] as i32 - w[2] as i32 == 1)
            && (w[2] as i32 - w[3] as i32 == 1);
        if asc || desc {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn common_passwords_score_zero() {
        assert_eq!(score("123456"), 0);
        assert_eq!(score("password"), 0);
        assert_eq!(score("qwerty123"), 0);
        assert_eq!(score("P@ssw0rd"), 0);
    }

    #[test]
    fn strength_scale() {
        assert_eq!(score(""), 0);
        assert_eq!(score("abc"), 0); // short
        assert_eq!(score("letmein"), 0); // common
        assert!(score("Tr0ub4dor&3xx") >= 3);
        assert!(score("correct-horse-battery-staple-9") >= 3);
        assert_eq!(score("aaaaaaaaaa"), 0); // repeat
        assert!(score("12345678") <= 2); // sequential-ish
    }

    #[test]
    fn single_class_capped() {
        // 12 lowercase letters: long but single class.
        assert!(score("abcdefghijkl") <= 2);
    }
}
