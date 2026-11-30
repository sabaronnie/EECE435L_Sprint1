"""Cross-platform commands behind each service's Makefile. Run from a service directory."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

SERVICE_DIRECTORY = Path.cwd()
ROOT = Path(__file__).resolve().parents[2]
GENERATED = ("target", "htmlcov", "profiling/results", ".pytest_cache")


def run(*command, **environment):
    """Run a command in the service directory and stop if it fails."""
    print("+", subprocess.list2cmdline(command), flush=True)
    # Unbuffered output keeps messages from nested commands in the order they happen.
    environment = {**os.environ, "PYTHONUNBUFFERED": "1", **environment}
    result = subprocess.run(command, cwd=SERVICE_DIRECTORY, env=environment)
    if result.returncode:
        sys.exit(result.returncode)


def show_help():
    for line in (SERVICE_DIRECTORY / "Makefile").read_text(encoding="utf-8").splitlines():
        match = re.match(r"([a-z-]+):.*?## (.+)", line)
        if match:
            print(f"{match[1]:16} {match[2]}")


def pyb(*arguments):
    # PyBuilder has no "python -m" entry point. Its own virtual environments exceed the Windows
    # path length limit, so it uses the environment prepared by "make install".
    start = "import sys; from pybuilder.cli import main; sys.exit(main(*sys.argv[1:]))"
    run(sys.executable, "-c", start, "--no-venvs", *arguments)


def test(*arguments):
    run(sys.executable, "-m", "pytest", "tests", "-v", *arguments)


def coverage():
    run(sys.executable, "-m", "coverage", "run", "-m", "pytest", "tests", "-q")
    run(sys.executable, "-m", "coverage", "report")
    run(sys.executable, "-m", "coverage", "html")


def profile():
    run(sys.executable, str(ROOT / "microservices" / "_shared" / "profile_service.py"))


def serve(port):
    path = os.pathsep.join(filter(None, [str(ROOT), os.environ.get("PYTHONPATH")]))
    run(sys.executable, "-m", "flask", "--app", "wsgi", "run", "--port", port, PYTHONPATH=path)


def clean():
    if not (SERVICE_DIRECTORY / "build.py").is_file():
        sys.exit("Run this command from a service directory")
    paths = [SERVICE_DIRECTORY / name for name in GENERATED]
    paths += SERVICE_DIRECTORY.rglob("__pycache__")
    for path in paths:
        if path.is_dir():
            shutil.rmtree(path)
            print("Removed", path.relative_to(SERVICE_DIRECTORY))
    (SERVICE_DIRECTORY / ".coverage").unlink(missing_ok=True)


COMMANDS = {
    "help": show_help, "pyb": pyb, "test": test, "coverage": coverage,
    "profile": profile, "serve": serve, "clean": clean,
}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit(f"Usage: tasks.py {{{','.join(COMMANDS)}}} [arguments]")
    COMMANDS[sys.argv[1]](*sys.argv[2:])
