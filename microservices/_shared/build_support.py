"""PyBuilder tasks imported by every service's build.py."""

from pathlib import Path
import shutil
import subprocess
import sys

from pybuilder.core import before, task
from pybuilder.errors import BuildFailedException

ROOT = Path(__file__).resolve().parents[2]
# All services share this code; wsgi.py selects the one that a package runs.
SHARED_MODULES = (
    "app.py", "auth.py", "cache.py", "config.py", "errors.py", "rate_limit.py",
    "redis_client.py", "runtime.py", "service_registry.py", "validation.py",
)
SHARED_PACKAGES = ("database", "services")


def configure(project):
    """Settings common to all nine builds."""
    project.depends_on_requirements(str(ROOT / "requirements.txt"))
    project.set_property("dir_source_main_python", "target/sources")
    project.set_property("distutils_readme_description", False)


@before("prepare")
def stage_sources(project, logger):
    """Collect this service's entry point and the shared code it needs."""
    target = Path(project.expand_path("$dir_source_main_python"))
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for name in SHARED_MODULES:
        shutil.copy2(ROOT / name, target / name)
    for name in SHARED_PACKAGES:
        shutil.copytree(ROOT / name, target / name, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy2(Path(project.basedir) / "wsgi.py", target / "wsgi.py")
    logger.info("Staged sources in %s", target)


@task("run_unit_tests")
def run_pytest(project, logger):
    """Run the service's tests with coverage, and fail the build if any test fails."""
    commands = (("run", "-m", "pytest", "tests", "-q"), ("report",))
    for command in commands:
        logger.info("Running coverage %s", " ".join(command))
        result = subprocess.run([sys.executable, "-m", "coverage", *command], cwd=project.basedir)
        if result.returncode:
            raise BuildFailedException("coverage %s failed", command[0])
