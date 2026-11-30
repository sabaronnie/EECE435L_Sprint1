"""PyBuilder configuration for the Users and Identity Management service."""

from pathlib import Path
import sys

from pybuilder.core import Author, init, use_plugin

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
# PyBuilder finds its tasks among this file's names, so these imports register them.
from build_support import configure, run_pytest, stage_sources  # noqa: E402,F401

use_plugin("python.core")
use_plugin("python.distutils")

name = "security-users-service"
version = "2.0.0"
summary = "Users and Identity Management service"
description = "Accounts, sessions, roles, and multi-factor authentication."
authors = [Author("Ronnie Saba", "")]
license = "Educational use"
default_task = ["clean", "publish"]


@init
def set_properties(project):
    configure(project)
