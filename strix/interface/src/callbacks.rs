//! Expose the host callbacks used by the native displays. Each host installs
//! its own fixed exports, so offline commands never import terminal or SDK
//! dependencies. Resolve the full table before modifying the host namespace.
use crate::api::*;

type Exports = &'static [(&'static str, &'static [&'static str])];

fn install(namespace: &Map<'_>, groups: Exports) -> PyResult<()> {
    let py = namespace.py();
    let bindings = PyDict::new(py);
    for &(source, names) in groups {
        let module = py.import(source)?;
        for &name in names {
            bindings.set_item(name, module.getattr(name)?)?;
        }
    }
    namespace.update(bindings.as_mapping())
}

#[pyfunction]
fn _bind_utilities(namespace: &Map<'_>) -> PyResult<()> {
    install(
        namespace,
        &[
            (
                "strix.interface.display",
                &[
                    "_slugify_for_run_name",
                    "process_pull_line",
                    "update_layer_status",
                    "_derive_target_label_for_run_name",
                    "validate_config_file",
                ],
            ),
            (
                "strix.interface.terminal_text",
                &[
                    "format_vulnerability_report",
                    "is_subscription_run",
                    "build_final_stats_text",
                    "build_live_stats_text",
                ],
            ),
            (
                "strix.interface.git_metadata",
                &[
                    "DiffEntry",
                    "RepoDiffScope",
                    "DiffScopeResult",
                    "_run_git_command",
                    "_run_git_command_raw",
                    "_is_ci_environment",
                    "_is_pr_environment",
                    "_is_git_repo",
                    "_is_repo_shallow",
                    "_git_ref_exists",
                    "_resolve_origin_head_ref",
                    "_extract_branch_name",
                    "_extract_github_base_sha",
                    "_resolve_default_branch_name",
                    "_resolve_base_ref",
                    "_get_current_branch_name",
                    "_parse_name_status_z",
                    "_classify_diff_entries",
                    "_truncate_file_list",
                    "build_diff_scope_instruction",
                    "_should_activate_auto_scope",
                    "_resolve_repo_diff_scope",
                ],
            ),
            (
                "strix.interface.environment",
                &[
                    "sanitize_name",
                    "derive_repo_base_name",
                    "derive_local_base_name",
                    "is_whitebox_scan",
                    "_is_within",
                    "API_SPEC_WORKSPACE_SUBDIR",
                    "check_docker_connection",
                    "image_exists",
                    "_workspace_file_dest",
                ],
            ),
            ("strix.telemetry", &["report_error"]),
        ],
    )
}

#[pyfunction]
fn _bind_console(namespace: &Map<'_>) -> PyResult<()> {
    install(
        namespace,
        &[
            ("strix.llm.warmup", &["start_import_warmup"]),
            ("rich.console", &["Console"]),
            ("strix.config", &["load_settings"]),
            ("strix.core.paths", &["RUNS_DIR_NAME", "run_dir_for"]),
            (
                "strix.interface.cli_args",
                &[
                    "ResumeError",
                    "load_resume_state",
                    "parse_arguments",
                    "resume_run_list_message",
                    "terminal_attached",
                ],
            ),
            (
                "strix.interface.interactive",
                &[
                    "InteractiveInterfaceExitedError",
                    "InteractiveSetupUnavailableError",
                ],
            ),
            (
                "strix.interface.scan_setup",
                &[
                    "ModelConnectionError",
                    "preflight_model_connection",
                    "preflight_request",
                ],
            ),
            (
                "strix.interface.update_check",
                &[
                    "is_binary_install",
                    "notify_update",
                    "prompt_update_if_available",
                    "restart_after_update",
                    "start_background_check",
                ],
            ),
            ("strix.report.writer", &["findings_fail_build"]),
            (
                "strix.telemetry",
                &["posthog", "scarf", "set_scan_phase", "report_error"],
            ),
            ("strix.telemetry.logging", &["setup_console_logging"]),
            (
                "strix.interface.display",
                &[
                    "_print_error_panel",
                    "_exception_messages",
                    "_print_cli_error",
                    "_print_model_connection_error",
                    "_subscription_error_hint",
                    "display_completion_message",
                    "_ROOT_SUBCOMMAND_HELP",
                    "_fall_back_to_headless",
                    "_pick_run_to_resume",
                ],
            ),
        ],
    )?;
    let py = namespace.py();
    let host = py
        .import("sys")?
        .getattr("modules")?
        .get_item(namespace.as_any().get_item("__name__")?)?;
    let warm = host.getattr("display")?.getattr("warm_up_llm")?;
    namespace.set_item(
        "warm_up_llm",
        py.import("functools")?
            .call_method1("partial", (warm, host))?,
    )?;
    namespace.set_item(
        "HEADLESS_HINT",
        "If Strix runs without a terminal (CI, nohup, pipes), pass -n to run headless.",
    )
}

#[pyfunction]
fn _bind_terminal(namespace: &Map<'_>) -> PyResult<()> {
    install(
        namespace,
        &[
            ("strix.core.agents", &["AgentCoordinator"]),
            (
                "strix.interface.scan_setup",
                &["preflight_model_connection"],
            ),
            (
                "strix.interface.tui.approval_history",
                &["record_approval_history"],
            ),
            (
                "strix.interface.tui.backend",
                &["TuiBackendServer", "TuiController"],
            ),
            ("strix.interface.tui.backend.live_view", &["TuiLiveView"]),
            (
                "strix.interface.tui.sidecar",
                &[
                    "check_return_code",
                    "child_environment",
                    "launch_options",
                    "launch_tui_process",
                    "package_version",
                    "terminal_output",
                    "terminate_process",
                    "tui_executable",
                    "tui_source_dir",
                    "wait_process",
                ],
            ),
            (
                "strix.report.state",
                &["ReportState", "set_global_report_state"],
            ),
            ("strix.telemetry", &["set_scan_phase", "report_error"]),
            ("strix.utils.resource_paths", &["get_strix_resource_path"]),
            (
                "strix.interface.display",
                &["_effort_fraction", "_revision_count", "_open_output_sink"],
            ),
        ],
    )
}

#[pyfunction]
fn _bind_headless(namespace: &Map<'_>) -> PyResult<()> {
    install(
        namespace,
        &[
            ("rich.console", &["Console"]),
            ("rich.live", &["Live"]),
            (
                "strix.interface.display",
                &[
                    "display_finding",
                    "display_startup",
                    "open_report",
                    "report_config",
                    "summary_panel",
                    "print_summary",
                ],
            ),
            (
                "strix.report.state",
                &["ReportState", "set_global_report_state"],
            ),
        ],
    )
}

#[pyfunction]
fn _bind_cloud_console(namespace: &Map<'_>) -> PyResult<()> {
    install(
        namespace,
        &[
            (
                "strix.interface.cloud_policy",
                &[
                    "_wait_status_error",
                    "_wait",
                    "_poll",
                    "_interrupted_scan_launch_error",
                    "_ambiguous_scan_launch_error",
                    "_scan_rejection_is_definitive",
                    "_audit_export_format",
                    "_one_time_secret_warning",
                    "_uses_raw_binary_stdout",
                    "_argv_uses_raw_binary_stdout",
                    "_handoff_link",
                    "_load_data",
                    "_merge_extra_body",
                    "_emit_binary",
                    "_write_binary_file",
                ],
            ),
            ("strix.interface.display", &["_emit_interrupted", "_dest"]),
            ("strix.interface.cloud.render", &["emit", "json_mode"]),
            ("uuid", &["uuid4"]),
        ],
    )
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        _bind_utilities,
        _bind_console,
        _bind_terminal,
        _bind_headless,
        _bind_cloud_console
    )
}

#[test]
fn failed_import_leaves_host_callbacks_intact() -> PyResult<()> {
    Python::attach(|py| {
        let host = kw!(py,"stdout"=>"original");
        let result = install(
            &host,
            &[
                ("sys", &["stdout", "stderr"]),
                ("builtins", &["_missing_callback"]),
            ],
        );
        assert!(result
            .unwrap_err()
            .is_instance_of::<pyo3::exceptions::PyAttributeError>(py));
        assert_eq!(host.len(), 1);
        assert!(host.as_any().get_item("stdout")?.eq("original")?);
        install(&host, &[("sys", &["stdout", "stderr"])])?;
        let sys = py.import("sys")?;
        for key in ["stdout", "stderr"] {
            assert!(host.as_any().get_item(key)?.is(sys.getattr(key)?));
        }
        Ok(())
    })
}
