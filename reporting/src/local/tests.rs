use super::*;
use links::allowed;
use std::fs;

#[test]
fn trust_compares_the_complete_normalized_origin() {
    let origin = Some("http://LOCALHOST.:80");
    assert!(allowed("http://localhost/device?code=1", origin, true));
    assert!(!allowed("http://localhost:88", origin, false));
    assert!(!allowed("https://example.org", origin, true));
    assert!(allowed(
        "https://auth.example.org/device?code=ABCD",
        origin,
        false
    ));
    assert!(allowed("https://[2606:4700:4700::1111]/", None, false));
    assert!(allowed("https://1.1.1.1", None, false));
}

#[test]
fn reject_ambiguous_private_and_active_content() {
    for url in [
        "javascript:alert(1)",
        "https://example.org/#frag",
        "http://example.org",
        "https://user:pass@example.org",
        "https://x%20.example",
        "https://host.local",
        "https://sub.localhost.",
        "https://example.org:0",
        "https://x.test:65536",
        "https://example.org:443:80",
        "https://example.org\\evil",
        "https://a.b/\u{9b}",
        "https://é.example",
        "https://x.a/\n",
        "https://0x7f.0.0.1",
        "https://127.1",
        "https://127.0.0.1",
        "https://[::ffff:127.0.0.1]",
        "https://[::1]",
        "https://[fe80::1]",
        "https://169.254.169.254",
        "https://100.64.1.1",
        "https://10.12.2.1",
        "https://[2001:db8::1]",
        "https://192.168.0.1",
        "https://001.01.0.01",
    ] {
        assert!(!allowed(url, None, false), "{url}");
    }
}

#[test]
fn terminal_table_covers_controls_and_direction_overrides() {
    let table = escapes();
    for code in [32, 126, 0x200d, 0x05d0, 0x1f600] {
        assert!(table.get(code.to_string()).is_none());
    }
    assert_eq!(format::label("abc\u{202e}txt"), r"abc\u202etxt");
    for (k, v) in [
        (0, "\\x00"),
        (7, "\\x07"),
        (27, "\\x1b"),
        (127, "\\x7f"),
        (155, "\\x9b"),
        (159, "\\x9f"),
        (0x2028, r"\u2028"),
        (0x202e, r"\u202e"),
        (0x2066, r"\u2066"),
        (0x61c, r"\u061c"),
    ] {
        assert_eq!(table[k.to_string()], v);
    }
}

fn temp() -> PathBuf {
    let mut n = [0; 16];
    getrandom::fill(&mut n).unwrap();
    std::env::temp_dir().join(format!("strix-policy-{:032x}", u128::from_le_bytes(n)))
}

#[test]
fn private_replacement_uses_new_owner_only_file_and_cleans_up() -> Result<()> {
    let dir = temp();
    fs::create_dir(&dir)?;
    let dest = dir.join("auth.json");
    let stale = dir.join("auth.json.tmp");
    fs::write(&stale, b"untouched")?;
    for content in ["first", "second\nUnicode ✓"] {
        private::write(&dest, content.as_bytes())?;
        assert_eq!(fs::read_to_string(&dest)?, content);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&dest)?.permissions().mode() & 0o777, 0o600);
        }
    }
    assert_eq!(fs::read_to_string(&stale)?, "untouched");
    fs::create_dir(dir.join("blocked"))?;
    assert!(private::write(&dir.join("blocked"), b"private").is_err());
    assert_eq!(fs::read_dir(&dir)?.count(), 3);
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn settings(path: &std::path::Path, persist: bool, env: Value) -> config::Settings {
    let fields=[("model",vec!["MODEL"]),("api_key",vec!["KEY","SECOND"]),("api_base",vec!["BASE"]),
        ("effort_models",vec!["EFFORT"]),("headers",vec!["HEADERS"])].map(|(name,aliases)|
        json!({"section":"llm","name":name,"aliases":aliases,"object":name=="headers"}));
    serde_json::from_value(json!({"path":path,"environment":env,"fields":fields,"persist":persist}))
        .unwrap()
}

#[test]
fn linked_settings_do_not_cross_connections() -> Result<()> {
    let dir = temp();
    let path = dir.join("config.json");
    let original = json!({"MODEL":"one","KEY":"sample","BASE":"old","EFFORT":"small"});
    settings(&path, true, original.clone()).resolve()?;
    for replacement in [
        json!({"MODEL":"new"}),
        json!({"SECOND":"new"}),
        json!({"BASE":"new"}),
    ] {
        assert_eq!(settings(&path, false, replacement).resolve()?, json!({}));
    }
    let same = settings(&path, false, json!({"SECOND":"sample"})).resolve()?;
    assert_eq!(
        same,
        json!({"llm":{"model":"one","api_base":"old","effort_models":"small"}})
    );
    let effort = settings(&path, false, json!({"EFFORT":"new"})).resolve()?;
    assert_eq!(effort["llm"]["api_key"], "sample");
    settings(&path, true, json!({"SECOND":"new"})).resolve()?;
    assert_eq!(
        settings(&path, false, json!({})).resolve()?,
        json!({"llm":{"api_key":"new"}})
    );
    settings(&path, true, json!({"KEY":"","SECOND":"ignored"})).resolve()?;
    assert_eq!(settings(&path, false, json!({})).resolve()?, json!({}));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn saved_objects_and_corrupt_files() -> Result<()> {
    let dir = temp();
    let path = dir.join("config.json");
    let read = || settings(&path, false, json!({})).resolve();
    assert_eq!(read()?, json!({}));
    fs::create_dir(&dir)?;
    for invalid in ["{", "null", r#"{"env":[]}"#] {
        fs::write(&path, invalid)?;
        assert_eq!(read()?, json!({}));
    }
    for headers in [json!({"a":"b"}), json!("{\"a\":\"b\"}")] {
        fs::write(
            &path,
            json!({"env":{"headers":headers,"model":"{}"}}).to_string(),
        )?;
        assert_eq!(read()?, json!({"llm":{"headers":{"a":"b"},"model":"{}"}}));
    }
    fs::write(&path, r#"{"env":{"HEADERS":"invalid"}}"#)?;
    assert_eq!(read()?["llm"]["headers"], "invalid");
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn human_rows_keep_payloads_out_of_summaries() {
    use super::cloud::{rows, View::*};
    let trace = rows(
        Trace,
        &[
            json!({"args":["dict",1]}),
            json!({"content":["str",2]}),
            json!({"finding":{"severity":"high","title":"sample"}}),
        ],
    );
    assert_eq!(
        trace,
        json!([{"summary":"arguments: 1 field(s)"},{"summary":"message: text (2 character(s))"},{"summary":"high: sample"}])
    );
    let review = rows(
        Review,
        &[
            json!({"repository_full_name":"team/repo","pr_number":17,"pr_title":"Fix","pr_state":"open","head_branch":"work","base_branch":"main","findings":{"total":7,"unresolved":{"total":2}}}),
        ],
    );
    assert_eq!(
        review[0],
        json!({"repository":"team/repo","pull_request":"#17 Fix [open]","branches":"work → main","findings":"2 open / 7 total"})
    );
    assert_eq!(
        rows(PullFinding, &[json!({"pr_title":"Summary"})])[0]["pull_request"],
        "Summary"
    );
    let location = rows(
        Location,
        &[
            json!({"method":"get","endpoint":"/example"}),
            json!({"target":"example"}),
        ],
    );
    assert_eq!(
        location,
        json!([{"location":"GET /example"},{"location":"example"}])
    );
    assert_eq!(
        rows(
            Package,
            &[json!({"package_name":"example","package_version":"1.0"})]
        )[0]["package"],
        "example@1.0"
    );
    let history = rows(
        History,
        &[
            json!({"new_snoozed_until":"a"}),
            json!({"previous_snoozed_until":"b"}),
            json!({}),
        ],
    );
    assert_eq!(
        history,
        json!([{"snooze":"set until a"},{"snooze":"cleared (was b)"},{}])
    );
    let scan = rows(
        Scan,
        &[
            json!({"scan_id":"one","urls":["example"],"repositories":[{"name":"demo","branch":"main"}],"has_code_upload":true,"findings":{"total":3}}),
        ],
    );
    assert_eq!(
        scan,
        json!([{"id":"one","target":"example | demo @ main (+1 more)","findings_count":3}])
    );
}

#[test]
fn repository_risk_summary_omits_unrelated_fields() {
    let rows = cloud::rows(
        cloud::View::Repositories,
        &[
            json!({}),
            json!({"repository":{"name":"example","organization_id":"private"},"summary":{"finding_count":7,"severity_counts":{"low":2,"critical":5},"malicious_count":1,"policy":{"mode":"audit","pr_checks_enabled":false}}}),
        ],
    );
    assert_eq!(rows.as_array().unwrap().len(), 1);
    let r = &rows[0];
    assert_eq!(r["severity"], "critical 5 · low 2");
    assert_eq!(r["policy"], "audit · PR checks off");
    assert_eq!(r["latest_scan"], "not run");
    assert_eq!(r["risks"], "1 malicious · 0 suspicious · 0 vulnerable");
    assert!(!r.to_string().contains("private"));
}

#[test]
fn bounded_metrics_keep_input_order_and_prefer_activity() -> Result<()> {
    let input = br#"{"operation":"metrics","data":{"group":[["z",{"group":[["b",{"scalar":0}],["a",{"scalar":1}]]}],["a",{"points":1}],["c",{"list":{"slot":2,"size":2}}]]}}"#;
    let mut output = vec![];
    display(input.as_slice(), &mut output)?;
    let result = serde_json::from_slice::<Value>(&output)?;
    assert_eq!(
        result["rows"],
        json!([
            ["z / b", null, [0]],
            ["z / a", null, [1]],
            ["a", null, ["1 data point(s)"]],
            ["c", 2, [0, ", ", 1]]
        ])
    );
    let many = cloud::Metrics::Group(
        (0..200)
            .map(|i| (i.to_string(), cloud::Metrics::Scalar(i)))
            .collect(),
    )
    .summary();
    assert_eq!(many["rows"].as_array().unwrap().len(), 36);
    assert_eq!(
        many["footer"],
        "Showing 36 of 200 summary metrics. Use --json for all data."
    );
    let mut points = vec![false; 300];
    assert_eq!(cloud::frequency(&points)["indexes"][0], 286);
    points[100] = true;
    points[250] = true;
    assert_eq!(
        cloud::frequency(&points),
        json!({"indexes":[100,250],"footer":"Showing 2 non-zero point(s) from 300 total. Use --json for the full series."})
    );
    assert_eq!(cloud::frequency(&[true; 100])["indexes"][0], 70);
    Ok(())
}

#[test]
fn pagination_reports_exact_resume_positions() {
    for (meta, expected) in [
        (
            json!({"offset":4,"limit":2,"total":3}),
            "No items at offset 4; 3 total. Retry with `--offset 2`.",
        ),
        (
            json!({"page":4,"total_items":51,"total_pages":3}),
            "No items on page 4; 51 total. Retry with `--page 3`.",
        ),
        (
            json!({"offset":0,"limit":2,"total":3}),
            "Showing 1-2 of 3. Continue with `--offset 2`.",
        ),
        (json!({"page":1,"total":0,"total_pages":0}), "0 total."),
        (
            json!({"page":1,"total":20,"total_pages":2}),
            "Page 1/2 · 20 total. Continue with `--page 2`.",
        ),
    ] {
        assert_eq!(cloud::pagination(&meta).as_deref(), Some(expected));
    }
    assert!(cloud::pagination(&json!({"total":42})).is_none());
}

#[test]
fn display_lifecycle_and_scope_bounds() {
    use cloud::{rows, View::*};
    let r = rows(
        Token,
        &[
            json!({"revoked_at":"yesterday","expires_at":"2001-01-01"}),
            json!({"expires_at":"2001-01-01T00:00:01"}),
            json!({"expires_at":"2999-12-31T23:00:00Z"}),
        ],
    );
    assert_eq!(r[0]["status"], "revoked");
    assert_eq!(r[1]["status"], "expired");
    assert_eq!(r[2]["status"], "active");
    assert_eq!(r[0]["access"], "all assets");
    let a = rows(
        Member,
        &[json!({"scopes":[{"type":"team","value":"one"},"two","three"]})],
    );
    assert_eq!(a[0]["access"], "team:one, two (+1 more)");
    let schedule = rows(
        Schedule,
        &[json!({"domain_ids":2,"repository_ids":1,"isPaused":true})],
    );
    assert_eq!(schedule[0]["target"], "2 domains · 1 repo");
    assert_eq!(schedule[0]["state"], "paused");
    let integrations = rows(
        Integration,
        &[json!({"account_email":"user@example.invalid"})],
    );
    assert_eq!(integrations[0]["account_login"], "user@example.invalid");
}

#[test]
fn display_pipe_reuses_worker_and_denies_file_operations() -> Result<()> {
    let mut out = Vec::new();
    let input = br#"{"operation":"frequency","active":[]}
{"operation":"presentation","view":"GET /schedules","data":{"direct":[0,3]},"meta":{}}
"#;
    display(input.as_slice(), &mut out)?;
    let values = serde_json::Deserializer::from_slice(&out)
        .into_iter::<Value>()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(values.len(), 2);
    assert_eq!(values[0], json!({"footer":null,"indexes":[]}));
    assert_eq!(values[1]["slot"], 0);
    assert_eq!(values[1]["kind"], "schedule");
    assert!(display(
        br#"{"operation":"profile","path":"/platform-auth.json","data":{"action":"read"}}"#
            .as_slice(),
        Vec::new()
    )
    .is_err());
    Ok(())
}

#[test]
fn callback_is_offline_and_waits_for_terminal_confirmation() {
    let page = super::format::callback_page();
    assert!(page.contains("data:image/png;base64,iVBOR"));
    assert!(!page.contains("<!--LOGO-->"));
    assert!(!page.contains("<script"));
    assert!(!page.contains("signed in"));
    assert!(page.contains("check whether sign-in succeeded"));
}

#[test]
fn subscription_lifecycle_preserves_other_providers() -> Result<()> {
    use profiles::{apply, Action::*};
    let dir = temp();
    let path = dir.join("nested/subscription-auth.json");
    assert_eq!(apply(&path, Read)?, Value::Null);
    assert!(!dir.exists());
    let record =
        json!({"type":"oauth","access":"a","refresh":"r","account_id":"example","expires_at":123});
    apply(
        &path,
        Save {
            record: record.as_object().unwrap().clone(),
        },
    )?;
    assert_eq!(apply(&path, Read)?["record"], record);
    apply(&path, Remove)?;
    apply(&path, Remove)?;
    assert!(!path.exists());
    let sibling = json!({"other":{"name":"Résumé"}});
    fs::write(&path, sibling.to_string())?;
    apply(
        &path,
        Save {
            record: record.as_object().unwrap().clone(),
        },
    )?;
    assert_eq!(apply(&path, Read)?["record"], record);
    apply(&path, Remove)?;
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&path)?)?, sibling);
    for incomplete in [
        json!({"type":"oauth","access":"a"}),
        json!({"type":"other","refresh":"r","access":"a","account_id":"x"}),
        json!({"type":"oauth","access":42,"refresh":"r","account_id":"x"}),
    ] {
        apply(
            &path,
            Save {
                record: incomplete.as_object().unwrap().clone(),
            },
        )?;
        assert_eq!(apply(&path, Read)?, Value::Null);
    }
    fs::write(&path, "{")?;
    assert!(apply(
        &path,
        Save {
            record: Default::default()
        }
    )
    .is_err());
    assert_eq!(fs::read_to_string(&path)?, "{");
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn platform_profile_is_private_and_rejects_invalid_records() -> Result<()> {
    use profiles::{apply, Action::*};
    let dir = temp();
    let path = dir.join("platform-auth.json");
    for version in [1, 2] {
        let record = json!({"api_token":"example","version":version,"local_error":"metadata"});
        apply(
            &path,
            Save {
                record: record.as_object().unwrap().clone(),
            },
        )?;
        assert_eq!(apply(&path, Read)?["record"], record);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        }
    }
    for bad in ["{", "[]", "null", "{}", r#"{"api_token":""}"#] {
        fs::write(&path, bad)?;
        assert_eq!(apply(&path, Read)?, Value::Null);
    }
    apply(&path, Remove)?;
    apply(&path, Remove)?;
    assert!(!path.exists());
    fs::create_dir(&path)?;
    let mut out = Vec::new();
    let request = json!({"operation":"profile","path":path,"data":{"action":"save","record":{"api_token":"private payload"}}});
    run(request.to_string().as_bytes(), &mut out)?;
    let error = String::from_utf8(out)?;
    assert!(error.contains("local_error"));
    assert!(!error.contains("private payload"));
    assert_eq!(fs::read_dir(&dir)?.count(), 1);
    assert!(apply(&dir.join("unrelated"), Remove).is_err());
    assert!(apply(std::path::Path::new("platform-auth.json"), Read).is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn only_one_process_can_claim_the_first_run_marker() -> Result<()> {
    let home = temp();
    let dir = home.join(".strix");
    assert!(private::first_run(&home).is_err());
    let winners = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..12)
            .map(|_| scope.spawn(|| private::first_run(&dir).unwrap()))
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .filter(|&v| v)
            .count()
    });
    assert_eq!(winners, 1);
    fs::write(dir.join(".seen"), "existing")?;
    assert!(!private::first_run(&dir)?);
    assert_eq!(fs::read_to_string(dir.join(".seen"))?, "existing");
    fs::remove_dir_all(home)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn profiles_do_not_follow_symlinks() -> Result<()> {
    use profiles::{apply, Action::*};
    let dir = temp();
    fs::create_dir(&dir)?;
    let path = dir.join("platform-auth.json");
    let other = dir.join("other");
    fs::write(&other, r#"{"api_token":"other"}"#)?;
    std::os::unix::fs::symlink(&other, &path)?;
    assert_eq!(apply(&path, Read)?, Value::Null);
    assert!(apply(
        &path,
        Save {
            record: Default::default()
        }
    )
    .is_err());
    assert!(apply(&path, Remove).is_err());
    assert!(path.is_symlink());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn status_and_scope_updates_never_return_a_bearer() -> Result<()> {
    use profiles::{apply, Action::*};
    let dir = temp();
    let path = dir.join("platform-auth.json");
    let scopes = |value: Value| Scopes {
        fields: value.as_object().unwrap().clone(),
    };
    let changes =
        json!({"scope_profile":"minimal","scopes":["read"],"scope_ceiling":["read","write"]});
    assert_eq!(apply(&path, scopes(changes.clone()))?, Value::Null);
    assert!(!path.exists());
    let record = json!({"api_token":"private","organization_id":"org","other":"private","email":{"secret":"private"}});
    apply(
        &path,
        Save {
            record: record.as_object().unwrap().clone(),
        },
    )?;
    assert_eq!(apply(&path, scopes(changes))?, Value::Null);
    let reply = apply(&path, Status)?;
    assert!(!reply.to_string().contains("private"));
    assert_eq!(
        reply["record"]["public"],
        json!({"organization_id":"org","organization_name":null,"email":"unknown","signed_in":true,"expires_at":null,"scopes":["read"]})
    );
    assert_eq!(reply["record"]["scope_profile"], "minimal");
    for invalid in [
        json!({"api_token":"different"}),
        json!({"scopes":[{}]}),
        json!({"scope_profile":55}),
    ] {
        assert!(apply(&path, scopes(invalid)).is_err());
    }
    assert_eq!(apply(&path, Read)?["record"]["api_token"], "private");
    assert!(apply(&dir.join("subscription-auth.json"), Status).is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}
