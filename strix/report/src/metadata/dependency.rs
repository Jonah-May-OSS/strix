//! Assemble dependency report fields without changing the supplied assessment.
use super::*;

fn nonempty(value: Option<&str>) -> Option<&str> {
    value.map(trim).filter(|s| !s.is_empty())
}

#[pyfunction(signature=(*,package_name,installed_version,package_ecosystem,fixed_version,introduced_by,dependency_path,manifest_path=None,reachability=None,reachability_evidence=None,advisory_cvss=None,contextual_cvss_breakdown=None,contextual_cvss_score=None,contextual_cvss_vector=None,contextual_cvss_reasoning=None))]
#[allow(clippy::too_many_arguments)]
pub(super) fn _build_dependency_metadata<'p>(
    py: Python<'p>,
    package_name: &str,
    installed_version: &str,
    package_ecosystem: Option<&str>,
    fixed_version: Option<&str>,
    introduced_by: Option<&str>,
    dependency_path: Option<&str>,
    manifest_path: Option<&str>,
    reachability: Option<&str>,
    reachability_evidence: Option<&str>,
    advisory_cvss: Option<&Obj<'p>>,
    contextual_cvss_breakdown: Option<&Dict<'p>>,
    contextual_cvss_score: Option<&Obj<'p>>,
    contextual_cvss_vector: Option<&str>,
    contextual_cvss_reasoning: Option<&str>,
) -> PyResult<Dict<'p>> {
    let out =
        dict!(py,"package_name"=>trim(package_name),"installed_version"=>trim(installed_version));
    if let Some(score) = advisory_cvss {
        out.set_item("advisory_cvss", score)?;
    }
    for (name, value) in [
        ("package_ecosystem", package_ecosystem),
        ("manifest_path", manifest_path),
        ("fixed_version", fixed_version),
        ("introduced_by", introduced_by),
        ("dependency_path", dependency_path),
        ("reachability", reachability),
    ] {
        if let Some(v) = nonempty(value) {
            out.set_item(name, v)?;
        }
    }
    if out.contains("reachability")? {
        if let Some(evidence) = nonempty(reachability_evidence) {
            out.set_item("reachability_evidence", evidence)?;
        }
    }
    // A partial contextual rating is not suitable for display.
    if let (Some(breakdown), Some(score), Some(vector), Some(reason)) = (
        contextual_cvss_breakdown.filter(|d| !d.is_empty()),
        contextual_cvss_score,
        contextual_cvss_vector.filter(|v| !v.is_empty()),
        nonempty(contextual_cvss_reasoning),
    ) {
        out.set_item("contextual_cvss_breakdown", breakdown)?;
        out.set_item("contextual_cvss_score", score)?;
        out.set_item("contextual_cvss_vector", vector)?;
        out.set_item(
            "contextual_cvss_reasoning",
            reason.chars().take(REASON_LIMIT).collect::<String>(),
        )?;
    }
    Ok(out)
}

#[pyfunction(signature=(*,cve,package_name,installed_version,fixed_version,introduced_by,dependency_path,reachability=None,reachability_evidence=None))]
#[allow(clippy::too_many_arguments)]
pub(super) fn _build_dependency_evidence(
    cve: &str,
    package_name: &str,
    installed_version: &str,
    fixed_version: Option<&str>,
    introduced_by: Option<&str>,
    dependency_path: Option<&str>,
    reachability: Option<&str>,
    reachability_evidence: Option<&str>,
) -> String {
    let mut evidence=format!("**Advisory evidence:** `{cve}` applies to `{package_name}` at installed version `{installed_version}`.");
    if let Some(fixed) = nonempty(fixed_version) {
        evidence.push_str(&format!(" The advisory is fixed in `{fixed}`."));
    }
    if let Some(parent) = nonempty(introduced_by) {
        evidence.push_str(&format!(
            "\n\n**Transitive dependency:** introduced by the direct dependency `{parent}`."
        ));
    }
    if let Some(path) = nonempty(dependency_path) {
        evidence.push_str(&format!("\n\n**Dependency chain:** `{path}`"));
    }
    let label=match trim(reachability.unwrap_or_default()).to_lowercase().as_str(){
        "reachable"=>"the advisory's vulnerable code runs in this codebase",
        "not_reachable"=>"the package is loaded, but this advisory's vulnerable code does not run here",
        "not_applicable"=>"the advisory does not apply here: the vulnerable package is not loaded, or the installed copy is not affected",
        _=>return evidence
    };
    evidence.push_str(&format!("\n\n**Usage analysis:** {label}."));
    if let Some(note) = nonempty(reachability_evidence) {
        evidence.push(' ');
        evidence.push_str(note);
    }
    evidence
}
