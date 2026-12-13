use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
}

pub fn scan(text: &str, enabled: &[String]) -> Vec<Finding> {
    let has = |name| enabled.iter().any(|v| v == name);
    let mut found = Vec::new();
    let add = |out: &mut Vec<Finding>, rule| {
        if !out.iter().any(|f| f.rule == rule) {
            out.push(Finding { rule });
        }
    };
    if has("api_key")
        && Regex::new(
            r"(?i)\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        )
        .unwrap()
        .is_match(text)
    {
        add(&mut found, "api_key");
    }
    if has("private_key") && text.contains("-----BEGIN ") && text.contains(" PRIVATE KEY-----") {
        add(&mut found, "private_key");
    }
    if has("database_url")
        && Regex::new(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s]+")
            .unwrap()
            .is_match(text)
    {
        add(&mut found, "database_url");
    }
    if has("cpf") && cpf_matches(text) {
        add(&mut found, "cpf");
    }
    if has("cnpj") && cnpj_matches(text) {
        add(&mut found, "cnpj");
    }
    if has("credit_card") && card_matches(text) {
        add(&mut found, "credit_card");
    }
    if has("api_key") && high_entropy_assignment(text) {
        add(&mut found, "high_entropy_secret");
    }
    found
}

fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}
fn cpf_matches(text: &str) -> bool {
    Regex::new(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
        .unwrap()
        .find_iter(text)
        .any(|m| valid_cpf(&digits(m.as_str())))
}
fn cnpj_matches(text: &str) -> bool {
    Regex::new(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b")
        .unwrap()
        .find_iter(text)
        .any(|m| valid_cnpj(&digits(m.as_str())))
}
fn card_matches(text: &str) -> bool {
    Regex::new(r"\b(?:\d[ -]?){13,19}\b")
        .unwrap()
        .find_iter(text)
        .any(|m| {
            let n = digits(m.as_str());
            n.len() >= 13 && n.len() <= 19 && luhn(&n)
        })
}
fn luhn(s: &str) -> bool {
    let sum: u32 = s
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let mut n = (b - b'0') as u32;
            if i % 2 == 1 {
                n *= 2;
                if n > 9 {
                    n -= 9;
                }
            }
            n
        })
        .sum();
    sum.is_multiple_of(10)
}
fn valid_cpf(s: &str) -> bool {
    if s.len() != 11 || s.bytes().all(|b| b == s.as_bytes()[0]) {
        return false;
    }
    let d = s.bytes().map(|b| (b - b'0') as u32).collect::<Vec<_>>();
    let a = (d[..9]
        .iter()
        .enumerate()
        .map(|(i, n)| n * (10 - i) as u32)
        .sum::<u32>()
        * 10)
        % 11;
    let b = (d[..10]
        .iter()
        .enumerate()
        .map(|(i, n)| n * (11 - i) as u32)
        .sum::<u32>()
        * 10)
        % 11;
    d[9] == if a == 10 { 0 } else { a } && d[10] == if b == 10 { 0 } else { b }
}
fn valid_cnpj(s: &str) -> bool {
    if s.len() != 14 || s.bytes().all(|b| b == s.as_bytes()[0]) {
        return false;
    }
    let d = s.bytes().map(|b| (b - b'0') as u32).collect::<Vec<_>>();
    let check = |slice: &[u32], weights: &[u32]| {
        let n = slice.iter().zip(weights).map(|(a, b)| a * b).sum::<u32>() % 11;
        if n < 2 { 0 } else { 11 - n }
    };
    d[12] == check(&d[..12], &[5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])
        && d[13] == check(&d[..13], &[6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])
}
fn high_entropy_assignment(text: &str) -> bool {
    Regex::new(r#"(?i)(?:secret|token|key|password)\s*[=:]\s*['\"]?([A-Za-z0-9+/=_-]{32,})"#)
        .unwrap()
        .captures_iter(text)
        .any(|c| entropy(&c[1]) >= 3.5)
}
fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1
    }
    let n = s.len() as f64;
    counts
        .into_iter()
        .filter(|&c| c > 0)
        .map(|c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}
