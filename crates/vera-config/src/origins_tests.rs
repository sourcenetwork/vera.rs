use super::*;

#[test]
fn accepts_browser_origins() {
    let origins = AllowedOrigins::new([
        "https://app.example",
        "http://localhost:5173",
        "http://127.0.0.1:8080",
        "http://[::1]:3000",
        "https://app.example:8443",
        "tauri://localhost",
        "chrome-extension://abcdefghijklmnop",
    ])
    .unwrap();
    assert_eq!(origins.entries().len(), 7);
    assert!(!origins.is_any());
    assert!(!origins.is_empty());
}

#[test]
fn empty_list_allows_nothing() {
    let origins = AllowedOrigins::new(Vec::<String>::new()).unwrap();
    assert!(origins.is_empty());
    assert!(!origins.is_any());
    assert_eq!(origins, AllowedOrigins::default());
}

#[test]
fn wildcard_only_alone() {
    assert!(AllowedOrigins::new(["*"]).unwrap().is_any());
    let error = AllowedOrigins::new(["https://app.example", "*"]).unwrap_err();
    assert_eq!(error.entry, "*");
    assert!(AllowedOrigins::new(["*", "*"]).is_err());
}

#[test]
fn refuses_entries_a_browser_never_sends() {
    for entry in [
        "",
        "null",
        "app.example",
        "https://app.example/",
        "https://app.example/path",
        "https://app.example?x=1",
        "https://app.example#top",
        "https://user@app.example",
        "https://App.example",
        "HTTPS://app.example",
        "https://",
        "https://:8080",
        "https://app.example:",
        "https://app.example:0",
        "https://app.example:080",
        "https://app.example:65536",
        "https://app.example:+8443",
        "https://app.example:443",
        "http://app.example:80",
        "https://*.example",
        "http://[::1",
        "http://[::1]x",
        "http://[0:0::1]",
        "http://[::G]",
        "1http://app.example",
    ] {
        assert!(
            AllowedOrigins::new([entry]).is_err(),
            "{entry:?} should be refused"
        );
    }
}

#[test]
fn deserializing_validates() {
    #[derive(serde::Deserialize)]
    struct Holder {
        allowed_origins: AllowedOrigins,
    }
    let parsed: Holder = toml::from_str(r#"allowed_origins = ["https://app.example"]"#).unwrap();
    assert_eq!(parsed.allowed_origins.entries(), ["https://app.example"]);
    let error = toml::from_str::<Holder>(r#"allowed_origins = ["https://app.example/"]"#)
        .err()
        .unwrap();
    assert!(error.to_string().contains("trailing slash"), "{error}");
    assert!(toml::from_str::<Holder>(r#"allowed_origins = [""]"#).is_err());
    assert!(toml::from_str::<Holder>(r#"allowed_origins = ["null"]"#).is_err());
}

#[test]
fn serializes_as_a_list() {
    let origins = AllowedOrigins::new(["https://app.example"]).unwrap();
    assert_eq!(
        serde_json::to_string(&origins).unwrap(),
        r#"["https://app.example"]"#
    );
}
