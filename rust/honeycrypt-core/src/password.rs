use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;

pub const COMMON_WORDS: &[&str] = &[
    "password", "welcome", "monkey", "dragon", "football", "baseball", "superman",
    "batman", "trustno1", "sunshine", "master", "hello", "freedom", "love", "princess",
    "shadow", "summer", "winter", "coffee", "guitar", "soccer", "flower", "secret",
];

pub const STRONG_WORDS: &[&str] = &[
    "Thunder", "Lightning", "Mountain", "Fortress", "Quantum", "Nebula", "Galaxy",
    "Infinity", "Horizon", "Cascade", "Vertex", "Matrix", "Cipher", "Crystal",
    "Anchor", "Beacon", "Canyon", "Dolphin", "Emerald", "Falcon", "Glacier",
    "Harbor", "Ivory", "Juniper", "Kestrel", "Lantern", "Monarch", "Nautilus",
    "Obsidian", "Pinnacle", "Quarry", "Redwood", "Sapphire", "Timber", "Umbra",
    "Vanguard", "Willow", "Zephyr", "Aegis", "Bramble", "Compass", "Daybreak",
    "Equinox", "Flint", "Granite", "Halcyon", "Ironwood", "Jasmine", "Keystone",
];

pub fn generate_weak() -> String {
    let mut rng = OsRng;
    let word = COMMON_WORDS.choose(&mut rng).unwrap().to_lowercase();
    match rng.gen_range(0..3) {
        0 => format!("{word}{}", rng.gen_range(0..10000)),
        1 => format!("{word}{}", 1960 + rng.gen_range(0..51)),
        _ => format!(
            "{}{}",
            word.replace('a', "@").replace('e', "3"),
            rng.gen_range(0..100)
        ),
    }
}

pub fn generate_strong(min_length: usize) -> String {
    let mut rng = OsRng;
    let w1 = *STRONG_WORDS.choose(&mut rng).unwrap();
    let w2 = *STRONG_WORDS.choose(&mut rng).unwrap();
    let w3 = *STRONG_WORDS.choose(&mut rng).unwrap();
    let num = 100 + rng.gen_range(0..900);
    let specials = [b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*'];
    let special = *specials.choose(&mut rng).unwrap() as char;

    let mut pwd = format!("{w1}{special}{num}{w2}");
    if pwd.len() < min_length {
        pwd = format!("{pwd}-{w3}");
    }
    while pwd.len() < min_length {
        pwd.push(char::from_digit(rng.gen_range(0..10), 10).unwrap());
    }
    pwd
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrengthLevel {
    Empty,
    Weak,
    Medium,
    Strong,
    VeryStrong,
}

pub fn calculate_strength(password: &str) -> (i32, StrengthLevel, &'static str, [u8; 3]) {
    if password.is_empty() {
        return (0, StrengthLevel::Empty, "No Password", [0x5f, 0x63, 0x68]);
    }

    let mut score: i32 = 0;
    let char_len = password.chars().count();
    if char_len >= 8 {
        score += 1;
    }
    if char_len >= 12 {
        score += 1;
    }
    if char_len >= 16 {
        score += 1;
    }
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        score += 1;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        score += 1;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        score += 1;
    }
    if password.chars().any(|c| !c.is_ascii_alphanumeric()) {
        score += 1;
    }
    let lower = password.to_lowercase();
    if lower.contains("password") || lower.contains("123456") || lower.contains("qwerty") {
        score -= 2;
    }

    let score = score.max(0);
    if score <= 2 {
        (score, StrengthLevel::Weak, "Weak", [0xe6, 0x39, 0x46])
    } else if score <= 4 {
        (score, StrengthLevel::Medium, "Medium", [0xff, 0xd1, 0x66])
    } else if score <= 6 {
        (score, StrengthLevel::Strong, "Strong", [0x06, 0xd6, 0xa0])
    } else {
        (score, StrengthLevel::VeryStrong, "Very Strong", [0x00, 0xff, 0x88])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strength_scoring_matches_baseline() {
        assert_eq!(calculate_strength("").1, StrengthLevel::Empty);
        assert_eq!(calculate_strength("abc").1, StrengthLevel::Weak);
        assert_eq!(calculate_strength("password1").1, StrengthLevel::Weak);
        assert_eq!(calculate_strength("Abcdef12").1, StrengthLevel::Medium);
        assert_eq!(calculate_strength("Thunder!492N").1, StrengthLevel::Strong);
        assert_eq!(calculate_strength("Thunder!492Nebul@").1, StrengthLevel::VeryStrong);
    }
}
