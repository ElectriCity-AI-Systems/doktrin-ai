from __future__ import annotations

import json
import os
from contextlib import contextmanager
from pathlib import Path

from modules.aibom_manager import AIBOMManager
from modules.artifact_trust import ArtifactTrust
from modules.install_doctor import InstallDoctor
from modules.policy_engine import PolicyEngine
from modules.policy_package_manager import DoctrinePackageManager, PolicyPackageManager
from modules.provenance_engine import ProvenanceEngine
from modules.release_builder import ReleaseBuilder
from modules.release_gate import ReleaseGate
from modules.release_provenance import ReleaseProvenance
from modules.reproducible_builds import ReproducibleBuilds
from modules.sbom_manager import SBOMManager
from modules.secret_guard import SecretGuard
from modules.bundle_sanitizer import BundleSanitizer
from modules.distribution_profile import DistributionProfileRegistry


REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "storage" / "provenance_schema.sql"


def create_minimal_release_project(root: Path):
    files = {
        "app.py": "print('app')\n",
        "doktrin_engine.py": "DOCTRINE = '8.0'\n",
        "README.md": "# DOKTRIN-AI\n",
        "requirements.txt": "flask==3.1.0\n",
        "docs/architecture.md": "# Architecture\n",
        "docs/release-gates.md": "# Release Gates\n",
        "docs/install-upgrade-rollback.md": "# Install\n",
        "docs/release-hygiene.md": "# Hygiene\n",
        "docs/release-attestations.md": "# Attestations\n",
        "docs/reproducible-builds.md": "# Reproducibility\n",
        "modules/__init__.py": "",
        "modules/example.py": "VALUE = 1\n",
        "templates/index.html": "<html></html>\n",
        "static/script.js": "console.log('test');\n",
        "static/style.css": "body { color: #fff; }\n",
        "scripts/install_release.py": "print('install')\n",
        "scripts/upgrade_release.py": "print('upgrade')\n",
        "scripts/rollback_release.py": "print('rollback')\n",
        "config/policies.json": "{}\n",
    }
    for relative_path, content in files.items():
        target = root / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def write_release_profile_config(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "default_profile": "dev",
                "profiles": {
                    "dev": {
                        "include_paths": [
                            "app.py",
                            "doktrin_engine.py",
                            "modules",
                            "templates",
                            "static",
                            "config",
                            "docs",
                            "scripts",
                            "README.md",
                            "requirements.txt",
                        ],
                        "exclude_globs": [],
                        "docs_minimum": [
                            "README.md",
                            "docs/architecture.md",
                            "docs/release-gates.md",
                        ],
                        "gate_profile": "dev",
                        "ship_tests": False,
                    },
                    "prod": {
                        "include_paths": [
                            "app.py",
                            "doktrin_engine.py",
                            "modules",
                            "templates",
                            "static",
                            "config",
                            "docs",
                            "scripts",
                            "README.md",
                            "requirements.txt",
                        ],
                        "exclude_globs": [],
                        "docs_minimum": [
                            "README.md",
                            "docs/architecture.md",
                            "docs/release-gates.md",
                            "docs/install-upgrade-rollback.md",
                            "docs/release-hygiene.md",
                            "docs/release-attestations.md",
                            "docs/reproducible-builds.md",
                        ],
                        "gate_profile": "prod",
                        "ship_tests": False,
                    },
                },
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )


def make_release_builder(project_root: Path, export_dir: Path) -> ReleaseBuilder:
    profile_config = export_dir / "release_profiles.yaml"
    write_release_profile_config(profile_config)
    trust = ArtifactTrust()
    provenance = ProvenanceEngine(db_path=export_dir / "provenance.db", schema_path=SCHEMA_PATH)
    release_gate = ReleaseGate()
    policy_packages = PolicyPackageManager(
        export_dir=export_dir / "packages",
        trust=trust,
        provenance=provenance,
        release_gate=release_gate,
    )
    doctrine_packages = DoctrinePackageManager(
        export_dir=export_dir / "packages",
        trust=trust,
        provenance=provenance,
        release_gate=release_gate,
    )
    return ReleaseBuilder(
        project_root=project_root,
        export_dir=export_dir,
        profiles=DistributionProfileRegistry(config_path=profile_config),
        sanitizer=BundleSanitizer(),
        secret_guard=SecretGuard(),
        reproducibility=ReproducibleBuilds(export_dir=export_dir),
        release_provenance=ReleaseProvenance(export_dir=export_dir / "attestations", provenance_engine=provenance),
        sbom_manager=SBOMManager(export_dir=export_dir / "sbom"),
        aibom_manager=AIBOMManager(export_dir=export_dir / "sbom"),
        policy_packages=policy_packages,
        doctrine_packages=doctrine_packages,
        policy_engine=PolicyEngine(),
        install_doctor=InstallDoctor(),
        artifact_trust=trust,
        release_gate=release_gate,
    )


@contextmanager
def signed_release_environment():
    previous = {
        "DOKTRIN_POLICY_FEDERATION_SECRET": os.environ.get("DOKTRIN_POLICY_FEDERATION_SECRET"),
        "DOKTRIN_PACKAGE_SIGNER": os.environ.get("DOKTRIN_PACKAGE_SIGNER"),
        "DOKTRIN_ATTESTATION_SECRET": os.environ.get("DOKTRIN_ATTESTATION_SECRET"),
        "SOURCE_DATE_EPOCH": os.environ.get("SOURCE_DATE_EPOCH"),
    }
    os.environ["DOKTRIN_POLICY_FEDERATION_SECRET"] = "unit-test-policy-secret"
    os.environ["DOKTRIN_PACKAGE_SIGNER"] = "local-operator"
    os.environ["DOKTRIN_ATTESTATION_SECRET"] = "unit-test-attestation-secret"
    os.environ["SOURCE_DATE_EPOCH"] = "1767225600"
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
