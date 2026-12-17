use super::*;

#[test]
fn strips_csi_osc_and_c1_in_values_and_keys() -> Result<()> {
    let hostile = "safe\x1b[31mred\x1b[0m\x1b]52;c;Y2xpcGJvYXJk\x07\u{85}tail";
    let original = json!({"header\x1b]52;c;Y2xpcA==\x1b\\":[hostile,"é\n\t雪"]});
    let expected = json!({"header":["saferedtail","é\n\t雪"]});
    assert_eq!(item(&original)?, expected);
    assert_eq!(dispatch("wire", original.clone())?, expected);
    assert_eq!(
        original.as_object().unwrap().values().next().unwrap()[0],
        hostile
    );
    assert_eq!(clean("a\x1b[?25lb\x1b[?25hc"), "abc");
    assert_eq!(clean("before\x1b[31"), "before[31");
    Ok(())
}

#[test]
fn state_fallback_keeps_usage_and_workspace_and_drops_unknown_fields() -> Result<()> {
    let usage = json!({"total_tokens":720_400,"cost":20.0});
    let snapshot = state(json!({
        "usage":usage,"working_dir":"project","pending_mount":"current-project",
        "future_oversized_field":"x".repeat(100_000),"targets":[],"messages":[],
        "approval_on_timeout":"block"
    }))?;
    assert_eq!(snapshot["projection_truncated"], true);
    assert_eq!(snapshot["usage"], usage);
    assert_eq!(snapshot["working_dir"], "project");
    assert_eq!(snapshot["pending_mount"], "current-project");
    assert_eq!(snapshot["approval_on_timeout"], "block");
    assert!(snapshot.get("future_oversized_field").is_none());
    assert!(serde_json::to_vec(&snapshot)?.len() <= STATE_BYTES);
    Ok(())
}

#[test]
fn image_budget_is_in_bytes_and_separate_from_text() -> Result<()> {
    let uri = format!("data:image/png;base64,{}", "A".repeat(100_000));
    let image = json!({"type":"image","image_url":uri});
    assert_eq!(project(&json!(uri), MAX_STRING, 200), uri);
    assert_eq!(item(&image)?, image);
    for data in ["A".repeat(3 * 1024 * 1024), "雪".repeat(800_000)] {
        assert_eq!(
            project(
                &json!(format!("data:image/png;base64,{data}")),
                MAX_STRING,
                200
            ),
            "[image omitted from terminal projection]"
        );
    }
    Ok(())
}

#[test]
fn respects_unicode_count_depth_and_collection_limits() {
    assert_eq!(
        shorten("é雪😃", 2),
        "é雪\n...[1 characters omitted from terminal projection]"
    );
    assert_eq!(
        project(&json!([1, 2, 3]), 8, 2),
        json!([1, 2, "[1 items omitted from terminal projection]"])
    );
    assert_eq!(
        project(&json!({"a":1,"b":2}), 8, 1),
        json!({"a":1,"_projection_notice":"1 fields omitted from terminal projection"})
    );
    let nested = (0..9).fold(json!("leaf"), |v, _| json!([v]));
    assert_eq!(
        project(&nested, 8, 2).pointer("/0/0/0/0/0/0/0/0").unwrap(),
        "[nested value omitted from terminal projection]"
    );
}

#[test]
fn oversized_collections_keep_identity_and_do_not_mutate_source() -> Result<()> {
    let body = json!({"id":"a","data":{"content":"x".repeat(2*1024*1024)}});
    let row = item(&body)?;
    assert!(row["data"]["content"]
        .as_str()
        .unwrap()
        .contains("characters omitted"));
    assert_eq!(
        body["data"]["content"].as_str().unwrap().len(),
        2 * 1024 * 1024
    );
    let source = json!({"id":"a","version":7,"data":vec!["🔒".repeat(8192);40]});
    let compact = item(&source)?;
    assert_eq!(
        compact,
        json!({"id":"a","version":7,"projection_truncated":true})
    );
    assert!(fits_item(&compact)?);
    Ok(())
}

#[test]
fn approval_summaries_preserve_existing_truncation_and_separate_limits() -> Result<()> {
    let text = format!("\x1b[31m{}", "x".repeat(2000));
    let rows = dispatch(
        "approvals",
        json!([{"summary":text},{"summary":text},{"summary":"small","truncated":true}]),
    )?;
    assert_eq!(rows[0]["truncated"], false);
    assert_eq!(rows[0]["summary"], "x".repeat(2000));
    assert_eq!(rows[1]["truncated"], true);
    assert!(rows[1]["summary"].as_str().unwrap().len() < 650);
    assert_eq!(rows[2]["truncated"], true);
    Ok(())
}

#[test]
fn protocol_handles_multiple_frames_and_fails_closed() -> Result<()> {
    let mut output = vec![];
    stream(
        &b"wire\t{\"a\":\"hi\\u0007\"}\nitems\t[]\n"[..],
        &mut output,
    )?;
    assert_eq!(output, b"{\"a\":\"hi\"}\n[]\n");
    for request in [
        "unsupported\t{}\n",
        "wire\t{bad}\n",
        "items\t[1]\n",
        "state-frame\t[3,1,[]]\n",
    ] {
        output.clear();
        assert!(stream(request.as_bytes(), &mut output).is_err());
        assert!(output.is_empty());
    }
    Ok(())
}
