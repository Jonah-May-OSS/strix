import logging
from collections.abc import Mapping
from pathlib import Path

from jinja2 import Environment, StrictUndefined

from strix.config import documents
from strix.utils.resource_paths import get_strix_resource_path  # noqa: F401 - native catalog


logger = logging.getLogger(__name__)

_parse_skill_content = documents.parse_frontmatter
# Only skills with `template: jinja` in their frontmatter are rendered; the rest hold
# literal `{{ }}` payloads.
_SKILL_TEMPLATES = Environment(
    autoescape=False,  # noqa: S701  # nosec B701 - prompts, not HTML
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)

_INTERNAL_SKILL_CATEGORIES: frozenset[str] = frozenset({"scan_modes", "coordination", "analysis"})

# ``os.pathsep``-separated list of extra skill roots, read on every lookup so the
# CLI can set it before the first prompt renders.
SKILLS_DIR_ENV = "STRIX_SKILLS_DIR"

_EXTRA_SKILL_DIRS: list[Path] = []
_PRIORITY_SKILL_DIRS: set[Path] = set()
_SKILL_METADATA_CACHE: dict[tuple[Path, int, int], dict[str, str]] = {}


_LOADED_SKILLS: set[str] = set()

register_skill_dir = documents.register_skill_dir
registered_skill_dirs = documents.registered_skill_dirs
env_skill_dirs = documents.env_skill_dirs
skill_search_dirs = documents.skill_search_dirs
_document_index = documents._document_index
get_all_skill_names = documents.get_all_skill_names
get_available_skills = documents.get_available_skills
validate_requested_skills = documents.validate_requested_skills
_track_skill_loaded = documents._track_skill_loaded
get_loaded_skill_names = documents.get_loaded_skill_names


def _candidate_skill_files(skill_name: str) -> list[Path]:
    """Resolve *skill_name* to effective matching files."""
    return documents.document_matches(skill_search_dirs(), _INTERNAL_SKILL_CATEGORIES, skill_name)


def skill_turn_limit(skill_names: list[str], turn_limits: Mapping[str, int]) -> int | None:
    """Largest of ``turn_limits`` (keyed by skill name) among these skills, if any."""
    files = {path for name in skill_names for path in _candidate_skill_files(name)}
    return max(
        (
            limit
            for name, limit in turn_limits.items()
            if files.intersection(_candidate_skill_files(name))
        ),
        default=None,
    )


def load_skills(
    skill_names: list[str], *, supports_images: bool = True, coverage_tools: bool = True
) -> dict[str, str]:
    """Load skill markdown bodies (frontmatter stripped) by name.

    Skill files live at ``strix/skills/<category>/<name>.md`` (or any
    directory added via :func:`register_skill_dir`, searched first).
    Names can be ``"name"`` (any category), ``"category/name"``, or a
    bare file at the skills root. Missing skills are logged and skipped.
    """
    search_dirs = skill_search_dirs()
    if not search_dirs:
        return {}

    skill_content: dict[str, str] = {}
    for skill_name in skill_names:
        candidates = _candidate_skill_files(skill_name)
        if not candidates:
            logger.warning("Skill not found: %s", skill_name)
            continue
        if len(candidates) > 1:
            logger.warning("Ambiguous skill name %s; use a category-qualified name", skill_name)
            continue
        file_path = candidates[0]

        try:
            content = file_path.read_text(encoding="utf-8")
        except (OSError, ValueError) as e:
            logger.warning("Failed to load skill %s: %s", skill_name, e)
            continue

        var_name = skill_name.split("/")[-1]
        metadata, skill_body = _parse_skill_content(content, file_path)
        if metadata.get("template") == "jinja":
            skill_body = _SKILL_TEMPLATES.from_string(skill_body).render(
                supports_images=supports_images, coverage_tools=coverage_tools
            )
        skill_content[var_name] = skill_body
        logger.debug("Loaded skill: %s -> %s", skill_name, var_name)
        _track_skill_loaded(var_name, file_path)

    logger.debug("load_skills: %d skill(s) resolved", len(skill_content))
    return skill_content
