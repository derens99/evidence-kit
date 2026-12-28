//! Simple POSIX-path glob matcher supporting `*`, `**`, and `?`.

/// Match a normalized relative path (forward slashes, no leading `./`) against a glob pattern.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat = pattern.trim_start_matches("./").replace('\\', "/");
    let p = path.trim_start_matches("./").replace('\\', "/");
    let pat_segs: Vec<&str> = pat.split('/').collect();
    let path_segs: Vec<&str> = p.split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        // "**" matches zero or more path segments.
        if match_segments(&pat[1..], path) {
            return true;
        }
        if !path.is_empty() {
            return match_segments(pat, &path[1..]);
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    if match_segment(pat[0], path[0]) {
        match_segments(&pat[1..], &path[1..])
    } else {
        false
    }
}

fn match_segment(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_cases() {
        assert!(glob_match("build.rs", "build.rs"));
        assert!(glob_match(".cargo/**", ".cargo/config.toml"));
        assert!(glob_match(".cargo/**", ".cargo/sub/mutants.toml"));
        assert!(glob_match("**/*.cassette", "tests/a/foo.cassette"));
        assert!(glob_match("**/*.cassette", "foo.cassette"));
        assert!(glob_match("**/__fixtures__/**", "src/__fixtures__/a.json"));
        assert!(glob_match("jest.config.*", "jest.config.ts"));
        assert!(glob_match("*.pth", "site.pth"));
        assert!(!glob_match("build.rs", "src/build.rs"));
        assert!(!glob_match("Cargo.toml", "crates/foo/Cargo.toml"));
        // Note: matching basename or full path is handled by harness helper where desired.
    }
}
