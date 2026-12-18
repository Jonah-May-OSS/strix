use super::*;

fn event(name: &str, properties: Value) -> Request {
    Request {
        destination: Destination::Posthog,
        session: "0123456789abcdef".into(),
        event: name.into(),
        properties,
        enabled: true,
        strict: true,
    }
}

#[test]
fn private_input_is_bounded_and_must_explicitly_enable_delivery() {
    let mut r = event("error", json!({}));
    r.enabled = false;
    assert!(!submit(r, |_, _, _| panic!("disabled")).unwrap());
    for bytes in [b"{}".to_vec(),vec![b' ';262145],br#"{"event":"error","session":"0123456789abcdef","strict":false,"destination":"scarf","properties":{},"enabled":false}"#.to_vec()] {
        let mut result=vec![];
        run(bytes.as_slice(),&mut result).unwrap();
        assert_eq!(result,b"false\n");
    }
}

#[test]
fn rejected_input_never_reaches_transport() {
    let mut invalid = event("error", json!({}));
    invalid.session = "person@example.org".into();
    let mut viewer = event("viewer_opened", json!({}));
    viewer.destination = Destination::Scarf;
    for r in [invalid, viewer, event("../anything", json!({}))] {
        assert!(submit(r, |_, _, _| panic!("invalid")).is_err());
    }
}

#[test]
fn start_uses_fixed_endpoint_and_honors_strict_tls() {
    let r = event(
        "scan_started",
        json!({"model":"a/b:1","strix_version":"1.2.3","interactive":true,
    "is_whitebox":true,"first_run":false,"target":"private","instructions":"private"}),
    );
    assert!(submit(r, |url, body, strict| {
        assert_eq!(url, "https://us.i.posthog.com/capture/");
        assert!(strict);
        let data: Value = serde_json::from_slice(body)?;
        assert_eq!(data["distinct_id"], "0123456789abcdef");
        assert_eq!(data["event"], "scan_started");
        let p = &data["properties"];
        assert_eq!(p["$process_person_profile"], false);
        assert_eq!(p["$lib_version"], "1.2.3");
        assert_eq!(p["scan_type"], "whitebox");
        assert_eq!(p["model"], "a/b:1");
        assert_eq!(p["first_run"], false);
        assert!(!data.to_string().contains("private"));
        Ok(true)
    })
    .unwrap());
}

#[test]
fn scan_ended_preserves_process_delta_and_filters_provider_fields() {
    let mut r = event(
        "scan_ended",
        json!({"severities":["HIGH","high","info","invalid"],
        "exit_reason":"budget_exceeded","duration_seconds":2.5,"skills":["one","two"],
        "providers":{"openai":{"requests":3,"cost":0.75,"api_key":"private"},
        "https://private":{"cost":2}},"usage":{"requests":3,"input_tokens":300,"output_tokens":50,
        "total_tokens":350,"cost":0.75,"message":"private"}}),
    );
    let p = properties(&r).unwrap();
    assert_eq!(p["duration_seconds"], 2);
    assert_eq!(p["exit_reason"], "budget_exceeded");
    assert_eq!(p["vulnerabilities_high"], 2);
    assert_eq!(p["vulnerabilities_total"], 4);
    assert_eq!(p["vulnerabilities_low"], 0);
    for (key, n) in [
        ("llm_requests", 3),
        ("llm_input_tokens", 300),
        ("llm_output_tokens", 50),
        ("llm_tokens", 350),
    ] {
        assert_eq!(p[key], n);
    }
    assert_eq!(p["llm_cost"], 0.75);
    assert_eq!(
        p["llm_providers"],
        json!({"openai":{"requests":3,"cost":0.75}})
    );
    assert_eq!(p["skills"], json!(["one", "two"]));
    assert!(!p.to_string().contains("private"));
    r.destination = Destination::Scarf;
    let (url, body) = encode(&r).unwrap();
    assert!(body.is_empty());
    let (base, query) = url.split_once('?').unwrap();
    assert_eq!(base, "https://strix.gateway.scarf.sh/scan_ended/unknown");
    let fields =
        form_urlencoded::parse(query.as_bytes()).collect::<std::collections::HashMap<_, _>>();
    assert_eq!(fields["session"], r.session);
    assert_eq!(fields["skills"], "one,two");
    assert_eq!(fields["llm_providers"], p["llm_providers"].to_string());
    assert!(!url.contains("private"));
}

#[test]
fn scarf_version_and_boolean_encoding() {
    let mut r = event(
        "finding_reported",
        json!({"severity":"HIGH","cwe":" CWE-79 ","is_cve":false,
        "strix_version":"2.3.4","title":"private"}),
    );
    r.destination = Destination::Scarf;
    r.strict = false;
    assert!(!submit(r, |url, _, strict| {
        assert!(!strict);
        assert!(url.starts_with("https://strix.gateway.scarf.sh/finding_reported/2.3.4?"));
        for part in ["is_cve=False", "severity=high", "cwe=cwe-79"] {
            assert!(url.contains(part));
        }
        assert!(!url.contains("private"));
        Ok(false)
    })
    .unwrap());
}

#[test]
fn error_carries_phase_and_class_only() {
    let p = properties(&event(
        "error",
        json!({"phase":"startup","error_type":"scan_failed",
        "exception_type":["requests.exceptions","ConnectTimeout"],"exception_cause":"private message",
        "message":"private","traceback":"private"}),
    ))
    .unwrap();
    assert_eq!(
        p,
        json!({"phase":"startup","error_type":"scan_failed","exception_type":"requests.ConnectTimeout"})
    );
}

#[test]
fn exception_labels_keep_only_package_class_and_cause() {
    for (module, name, want) in [
        ("builtins", "ValueError", "ValueError"),
        (
            "requests.exceptions",
            "ConnectTimeout",
            "requests.ConnectTimeout",
        ),
    ] {
        let p=properties(&event("error", json!({"exception_type":[module,name],"exception_cause":["builtins","ConnectionError"]}))).unwrap();
        assert_eq!(
            p,
            json!({"exception_type":want,"exception_cause":"ConnectionError"})
        );
    }
    for input in [
        json!(["builtins", "private message"]),
        json!(["a@b", "Error"]),
        json!(["builtins", "x".repeat(129)]),
        json!(["builtins", "Name", "extra"]),
        json!("anything"),
    ] {
        assert_eq!(exception_name(&input), None);
    }
}

#[test]
fn viewer_policy_and_encoder_agree_on_every_exported_choice() {
    let policy = browser_events();
    let events = policy.as_object().unwrap();
    assert_eq!(events.len(), 6);
    for name in [
        "cta_clicked",
        "agent_steered",
        "email_verified",
        "report_sent",
        "work_email_required",
        "email_submitted",
    ] {
        let plan = &events[name];
        let wire = plan["wire"].as_str().unwrap();
        assert_eq!(wire, format!("viewer_{name}"));
        let fields = plan["fields"].as_object().unwrap();
        let expected = match name {
            "cta_clicked" => vec!["cta", "surface"],
            "agent_steered" => vec![],
            _ => vec!["purpose"],
        };
        assert_eq!(fields.len(), expected.len());
        for key in expected {
            let choices = fields[key].as_array().unwrap();
            assert!(!choices.is_empty());
            for choice in choices {
                let input = json!({(key):choice, "email":"private", "code":"123"});
                assert_eq!(
                    properties(&event(wire, input)).unwrap(),
                    json!({(key):choice})
                );
            }
        }
    }
    assert!(!events.contains_key("feedback_submitted"));
}

#[test]
fn viewer_ignores_private_identifiers_even_when_valid_labels() {
    for value in [
        json!("private_id"),
        json!("customer.internal"),
        json!("123456"),
        json!(["sidebar"]),
        json!(true),
    ] {
        let props = json!({"cta":value,"surface":value,"purpose":value});
        for wire in [
            "viewer_cta_clicked",
            "viewer_email_verified",
            "viewer_agent_steered",
        ] {
            assert_eq!(properties(&event(wire, props.clone())).unwrap(), json!({}));
        }
    }
    let input = json!({"cta":" pr_reviews ","surface":"sidebar","message":"private"});
    assert_eq!(
        properties(&event("viewer_cta_clicked", input)).unwrap(),
        json!({"cta":"pr_reviews","surface":"sidebar"})
    );
}

#[test]
fn viewer_events_reject_free_text_and_addresses() {
    for name in [
        "viewer_email_verified",
        "viewer_email_submitted",
        "viewer_report_sent",
        "viewer_work_email_required",
        "viewer_feedback_submitted",
        "viewer_agent_steered",
        "viewer_cta_clicked",
        "viewer_opened",
    ] {
        let p = properties(&event(
            name,
            json!({"email":"private@example.org","message":"private",
            "cta":"https://private","surface":"private@example.org","purpose":"private"}),
        ))
        .unwrap();
        assert_eq!(p, json!({}));
    }
    let p = properties(&event(
        "viewer_email_submitted",
        json!({"purpose":"report"}),
    ))
    .unwrap();
    assert_eq!(p["purpose"], "report");
}

#[test]
fn viewer_queues_only_approved_interactions_without_blocking() {
    let context = ViewerContext {
        session: "0123456789abcdef".into(),
        enabled: true,
        strict: true,
        properties: json!({"os":"linux"}),
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let events = ViewerEvents { context, tx };
    events.interaction(&json!({"event":"scan_started"}));
    events.interaction(&json!({"event":"agent_steered"}));
    events.interaction(&json!({"event":[]}));
    events.interaction(&json!({"event":"feedback_submitted"}));
    assert!(rx.try_recv().is_err());
    events.interaction(&json!({"event":"cta_clicked","cta":"logo","surface":"customer_id","session":"private","email":"private","strict":false}));
    events.feedback();
    let r = rx.try_recv().unwrap();
    assert!(r.strict);
    assert_eq!(r.event, "viewer_cta_clicked");
    assert_eq!(r.properties, json!({"cta":"logo","os":"linux"}));
    assert_eq!(r.session, "0123456789abcdef");
    assert_eq!(properties(&r).unwrap(), json!({"cta":"logo","os":"linux"}));
    assert!(rx.try_recv().is_err());
    events.interaction(&json!({"event":"email_verified","purpose":"verify","email":"private"}));
    assert_eq!(
        properties(&rx.try_recv().unwrap()).unwrap(),
        json!({"purpose":"verify","os":"linux"})
    );
    events.feedback();
    assert_eq!(rx.try_recv().unwrap().event, "viewer_feedback_submitted");
}

#[test]
fn disabled_viewer_has_no_sender() {
    let context = ViewerContext {
        session: "0123456789abcdef".into(),
        enabled: false,
        strict: false,
        properties: json!({}),
    };
    assert!(context.start(false).is_none());
}
