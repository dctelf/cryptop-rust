use std::collections::HashMap;

pub fn kvparse(parseme: String) -> Option<HashMap<String, String>> {
    if parseme.is_empty() || !parseme.is_ascii() {
        return None
    }
    parseme
        .trim()
        .split('&')
        .map(|pair| {
            let (k,v) = pair.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()


}




#[derive(Debug, PartialEq)]
pub struct UserProfile {
    email:  String,
    uid:  u32,
    role:  String,

}

impl UserProfile {
    pub fn encode(&self) -> String {
    format!("email={}&uid={}&role={}", self.email, self.uid, self.role)
    }

}

pub fn parse_profile(encoded: String) -> Option<UserProfile> {
    let map = kvparse(encoded)?;
    profile_from_map(&map)
}

pub fn profile_from_map(map: &HashMap<String, String>) -> Option<UserProfile> {
    Some(UserProfile {
        email: map.get("email")?.clone(),
        uid:   map.get("uid")?.parse().ok()?,
        role:  map.get("role")?.clone(),
    })
}

pub fn profile_for(email: String) -> String {
    assert!(
        !email.contains(['&', '=']),
        "email must not contain '&' or '=': {email:?}"
    );

    let profile = UserProfile {
        email , 
        uid: 10, 
        role: String::from("user") 
    };

    profile.encode()

}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    // --- kvparse: valid input ---

    #[test]
    fn kvparse_challenge_example() {
        assert_eq!(
            kvparse("foo=bar&baz=qux&zap=zazzle".to_string()),
            Some(map(&[("foo", "bar"), ("baz", "qux"), ("zap", "zazzle")]))
        );
    }

    #[test]
    fn kvparse_single_pair() {
        assert_eq!(kvparse("a=1".to_string()), Some(map(&[("a", "1")])));
    }

    #[test]
    fn kvparse_empty_value_is_allowed() {
        assert_eq!(kvparse("a=&b=2".to_string()), Some(map(&[("a", ""), ("b", "2")])));
    }

    #[test]
    fn kvparse_value_may_contain_equals() {
        // split_once splits at the FIRST '=' only
        assert_eq!(kvparse("a=b=c".to_string()), Some(map(&[("a", "b=c")])));
    }

    #[test]
    fn kvparse_trims_surrounding_whitespace() {
        assert_eq!(kvparse("  a=1&b=2\n".to_string()), Some(map(&[("a", "1"), ("b", "2")])));
    }

    #[test]
    fn kvparse_duplicate_key_last_one_wins() {
        // documents current behaviour: collecting into a HashMap overwrites earlier values
        assert_eq!(kvparse("role=user&role=admin".to_string()), Some(map(&[("role", "admin")])));
    }

    // --- kvparse: rejected input ---

    #[test]
    fn kvparse_rejects_empty_string() {
        assert_eq!(kvparse(String::new()), None);
    }

    #[test]
    fn kvparse_rejects_whitespace_only() {
        assert_eq!(kvparse("   ".to_string()), None);
    }

    #[test]
    fn kvparse_rejects_pair_without_equals() {
        assert_eq!(kvparse("a=1&nonsense&b=2".to_string()), None);
    }

    #[test]
    fn kvparse_rejects_trailing_ampersand() {
        assert_eq!(kvparse("a=1&".to_string()), None);
    }

    #[test]
    fn kvparse_rejects_non_ascii() {
        assert_eq!(kvparse("name=café".to_string()), None);
    }

    // --- UserProfile::encode ---

    #[test]
    fn encode_uses_fixed_field_order() {
        let p = UserProfile {
            email: "foo@bar.com".to_string(),
            uid: 42,
            role: "admin".to_string(),
        };
        assert_eq!(p.encode(), "email=foo@bar.com&uid=42&role=admin");
    }

    // --- profile_for ---

    #[test]
    fn profile_for_challenge_example() {
        assert_eq!(
            profile_for("foo@bar.com".to_string()),
            "email=foo@bar.com&uid=10&role=user"
        );
    }

    #[test]
    fn profile_for_output_parses_back() {
        let encoded = profile_for("someone@example.com".to_string());
        assert_eq!(
            kvparse(encoded),
            Some(map(&[("email", "someone@example.com"), ("uid", "10"), ("role", "user")]))
        );
    }

    #[test]
    fn profile_for_accepts_empty_email() {
        assert_eq!(profile_for(String::new()), "email=&uid=10&role=user");
    }

    #[test]
    #[should_panic]
    fn profile_for_rejects_ampersand() {
        profile_for("foo@bar.com&role=admin".to_string());
    }

    #[test]
    #[should_panic]
    fn profile_for_rejects_equals() {
        profile_for("foo=bar@baz.com".to_string());
    }
}

