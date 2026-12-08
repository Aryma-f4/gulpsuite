use std::path::PathBuf;

use time::OffsetDateTime;

#[test]
fn a_startup_panic_writes_a_redacted_report_and_asks_for_the_crash_window() {
    let root: PathBuf = std::env::temp_dir().join(format!(
        "gulpsuite-crash-e2e-{}-{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let crashes = gulpsuite::platform_paths::data_dir_for(
        std::env::consts::OS,
        root.to_str(),
        root.to_str(),
    )
    .unwrap()
    .join("crashes");
    let record = root.join("launch-record.txt");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_gulpsuite"))
        .env("HOME", &root)
        .env("XDG_DATA_HOME", &root)
        .env("LOCALAPPDATA", &root)
        .env("GULPSUITE_TEST_PANIC", "1")
        .env("GULPSUITE_CRASH_LAUNCH_RECORD", &record)
        .output()
        .expect("run gulpsuite");
    assert!(!output.status.success(), "the test panic must end the process");

    let reports: Vec<PathBuf> = std::fs::read_dir(&crashes)
        .expect("crash folder exists")
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            name.starts_with("crash-") && name.ends_with(".txt")
        })
        .collect();
    assert_eq!(reports.len(), 1, "exactly one report: {reports:?}");
    let text = std::fs::read_to_string(&reports[0]).unwrap();
    assert!(text.starts_with("Gulpsuite crash report"), "{text}");
    assert!(text.contains("Thread: main"), "{text}");
    assert!(text.contains("https://<redacted>"), "{text}");
    assert!(!text.contains("client.example"), "{text}");
    assert!(!text.contains("0123456789abcdef"), "{text}");

    let launched = std::fs::read_to_string(&record).expect("launch record written");
    assert_eq!(PathBuf::from(launched.trim()), reports[0]);
    let _ = std::fs::remove_dir_all(&root);
}
