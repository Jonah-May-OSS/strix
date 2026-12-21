from pathlib import Path

from strix.config import documents

SKILLS_DIR_ENV: str
_EXTRA_SKILL_DIRS: list[Path]
_PRIORITY_SKILL_DIRS: set[Path]
_SKILL_METADATA_CACHE: dict[tuple[Path, int, int], dict[str, str]]
_LOADED_SKILLS: set[str]
_INTERNAL_SKILL_CATEGORIES: frozenset[str]
_parse_skill_content = documents.parse_frontmatter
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
skill_turn_limit = documents.skill_turn_limit

def _candidate_skill_files(skill_name: str) -> list[Path]: ...
def load_skills(
    skill_names: list[str], *, supports_images: bool = True, coverage_tools: bool = True
) -> dict[str, str]: ...
