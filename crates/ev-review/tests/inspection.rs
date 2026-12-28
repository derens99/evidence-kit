use std::{fs, process::Command};

#[test]
fn inspection_cannot_present_claimed_success_as_verified() {
    let dir = std::env::temp_dir().join(format!(
        "ev-inspect-{}",
        ev_contract::csprng_nonce_hex().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let input = dir.join("evidence.json");
    let page = dir.join("inspection.html");
    fs::write(&input, br#"{"predicateType":"<script>bad()</script>","predicate":{"execution":{"aggregate_verdict":"verified"}}}"#).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ev-review"));
    cmd.arg("render").arg(&input).arg("--html").arg(&page);
    let default = cmd.output().unwrap();
    assert_eq!(default.status.code(), Some(10));
    assert!(!page.exists());
    let inspected = cmd.arg("--allow-unverified").output().unwrap();
    assert_eq!(inspected.status.code(), Some(10));
    let html = fs::read_to_string(&page).unwrap();
    let stdout = String::from_utf8(inspected.stdout).unwrap();
    for output in [&html, &stdout] {
        assert!(output.contains("UNVERIFIED"));
        assert!(output.contains("untrusted_data"));
        assert!(output.contains("aggregate_verdict"));
        assert!(!output.contains("GREEN"));
    }
    assert!(!html.contains("<script>"));
    fs::remove_dir_all(dir).unwrap();
}
