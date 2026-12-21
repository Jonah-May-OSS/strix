# -*- mode: python ; coding: utf-8 -*-

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

project_root = Path(SPECPATH)
strix_root = project_root / 'strix'

tui_name = 'strix-tui.exe' if sys.platform == 'win32' else 'strix-tui'
tui_binary = project_root / 'build' / 'sidecar' / tui_name
if not tui_binary.is_file():
    raise FileNotFoundError(
        f'Missing Go TUI sidecar at {tui_binary}; run `make tui-build` first'
    )
report_name = 'strix-report.exe' if sys.platform == 'win32' else 'strix-report'
report_binary = project_root / 'build' / 'sidecar' / report_name
if not report_binary.is_file():
    raise FileNotFoundError('Build strix-report with make report-build or uv build --wheel')
binaries = [(str(tui_binary), 'strix/bin'), (str(report_binary), 'strix/bin')]

datas = [(str(project_root / 'reporting' / 'DEJAVU-LICENSE.txt'), 'strix/bin')]

for md_file in strix_root.rglob('skills/**/*.md'):
    rel_path = md_file.relative_to(project_root)
    datas.append((str(md_file), str(rel_path.parent)))

for jinja_file in strix_root.rglob('agents/**/*.jinja'):
    rel_path = jinja_file.relative_to(project_root)
    datas.append((str(jinja_file), str(rel_path.parent)))

for xml_file in strix_root.rglob('*.xml'):
    rel_path = xml_file.relative_to(project_root)
    datas.append((str(xml_file), str(rel_path.parent)))

datas += collect_data_files('tiktoken')
datas += collect_data_files('tiktoken_ext')

datas += collect_data_files('litellm')

datas += collect_data_files('agents', includes=['**/*.md', '**/*.jinja', '**/*.json'])

hiddenimports = [
    # Core dependencies
    'litellm',
    'litellm.llms',
    'litellm.llms.openai',
    'litellm.llms.anthropic',
    'litellm.llms.vertex_ai',
    'litellm.llms.bedrock',
    'litellm.utils',
    'litellm.caching',

    # Rich console
    'rich',
    'rich.console',
    'rich.panel',
    'rich.text',
    'rich.markup',
    'rich.style',
    'rich.align',
    'rich.live',

    # Pydantic
    'pydantic',
    'pydantic_settings',
    'pydantic.fields',
    'pydantic_core',
    'email_validator',

    # Docker
    'docker',
    'docker.api',
    'docker.models',
    'docker.errors',

    # HTTP/Networking
    'httpx',
    'httpcore',
    'requests',
    'urllib3',
    'certifi',

    # Jinja2 templating
    'jinja2',
    'jinja2.ext',
    'markupsafe',

    # XML parsing
    'xmltodict',
    'defusedxml',
    'defusedxml.ElementTree',

    # Syntax highlighting

    # Tiktoken (for token counting)
    'tiktoken',
    'tiktoken_ext',
    'tiktoken_ext.openai_public',

    # Tenacity retry
    'tenacity',

    # CVSS scoring
    'cvss',
    # Markdown frontmatter is parsed through the native configuration module.
    'yaml',

    # Strix modules
    'strix',
    'strix.interface',
    'strix.interface.main',
    'strix.interface.cli',
    'strix.interface.tui',
    'strix.interface.tui.runtime',
    'strix.interface.tui.live_view',
    'strix.interface.tui.backend',
    'strix.interface.tui.backend.controller',
    'strix.interface.tui.backend.messages',
    'agents.tool',
    'strix.tools.mcp',
    'strix.tools.mcp.agent_tools',
    'strix.tools.mcp.client',
    'strix.tools.mcp.registry',
    'strix.tools.mcp.session',
    'mcp.shared.exceptions',
    'strix.interface.tui.backend.server',
    'strix.interface.cli_args',
    'strix.interface.scan_setup',
    'strix.interface.update_check',
    'strix.interface.utils',
    'strix.agents',
    'strix.agents.factory',
    'strix.agents.prompt',
    'strix.storage',
    'strix.config',
    'strix.runtime.status',
    'strix.tools.wait_for_user',
    'strix.tools.wait_for_user.tool',
    'strix.config.loader',
    'strix.config.settings',
    'strix.config.codex',
    'strix.core',
    'strix.core.agents',
    'strix.core.hooks',
    'agents.lifecycle',
    'strix.core.execution',
    'strix.core.inputs',
    'strix.core.paths',
    'strix.core.runner',
    'strix.core.sessions',
    'strix.report',
    'strix.config.models',
    'agents.models.openai_responses',
    'agents.model_settings',
    'agents.retry',
    'agents.run_internal.model_retry',
    'litellm.exceptions',
    'strix.core.action_approval_files',
    'strix.core.action_approvals',
    'openai.types.shared',
    'strix.llm',
    'strix.llm.request_log',
    'strix.tools.coverage.tools',
    'agents.usage',
    'agents.models.interface',
    'agents.models.default_models',
    'agents.models.multi_provider',
    'agents.extensions.models.litellm_model',
    'agents.models.fake_id',
    'openai.types.responses',
    'strix.interface.viewer',
    'strix.interface.viewer.native',
    'strix.interface.resume_picker',
    'strix.interface.viewer.server',

    'cryptography',
    'strix.runtime',
    'strix.runtime.backends',
    'strix.runtime.caido_bootstrap',
    'strix.runtime.docker_client',
    'strix.runtime.session_manager',
    'strix.telemetry',
    'strix.interface.terminal_text',
    'webbrowser',
    # Imported from PyO3, outside PyInstaller's Python import graph.
    'unicodedata',
    'strix.interface.cloud',
    'strix.interface.cloud.runner',
    'strix.interface.cloud.spec',
    'strix.interface.cloud.source_scan',
    'strix.interface.cloud.source_upload',
    'strix.interface.cloud.render',
    'strix.interface.cloud.arguments',
    'strix.interface.cloud.payment_proxy',
    'strix.interface.auth_cli',
    'strix.interface.platform_cli',
    'strix.interface.cloud.billing',
    'strix.interface.cloud.session',
    'strix.interface.cloud.workspaces',
    'strix.interface.tui.approval_history',
    'http.server',
    'tarfile',
    'agents.sandbox.entries',
    'strix.interface.cloud.http',
    'rich.table',
    'strix.utils.local_policy',
    'strix.utils.resource_paths',
    'strix.tools',
    'strix.tools.nullish',
    'strix.tools.agents_graph.tools',
    'strix.tools.finish.tool',
    'strix.tools.notes.tools',
    'strix.tools._record_tool',
    'strix.tools.test_objects',
    'strix.tools.proxy._calls',
    'strix.tools.proxy.tools',
    'strix.tools.python.tool',
    'strix.tools.reporting.tool',
    'strix.tools.thinking.tool',
    'strix.tools.todo.tools',
    'strix.tools.web_search.tool',
    'strix.skills',
]

hiddenimports += collect_submodules('litellm')
hiddenimports += collect_submodules('google.auth')
hiddenimports += collect_submodules('google.oauth2')
hiddenimports += collect_submodules('rich')
hiddenimports += collect_submodules('pydantic')
excludes = [
    'reportlab', 'pypdf',
    # Sandbox-only packages
    'playwright',
    'playwright.sync_api',
    'playwright.async_api',
    'IPython',
    'ipython',
    'libtmux',
    'pyte',
    'openhands_aci',
    'openhands-aci',
    'numpydoc',

    # Google Cloud / Vertex AI
    'google.cloud',
    'google.cloud.aiplatform',
    'google.api_core',
    'google.protobuf',
    'grpc',
    'grpcio',
    'grpcio_status',

    # Test frameworks
    'pytest',
    'pytest_asyncio',
    'pytest_cov',
    'pytest_mock',

    # Development tools
    'mypy',
    'ruff',
    'black',
    'isort',
    'pylint',
    'pyright',
    'bandit',
    'pre_commit',

    # Unnecessary for runtime
    'tkinter',
    'matplotlib',
    'numpy',
    'pandas',
    'scipy',
    'cv2',
]

a = Analysis(
    ['strix/interface/entrypoint.py'],
    pathex=[str(project_root)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='strix',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
