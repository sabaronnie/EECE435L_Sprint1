"""PyBuilder configuration for the Security Audit Logging service."""

from pathlib import Path
import sys

from pybuilder.core import Author, init, use_plugin

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
# PyBuilder finds its tasks among this file's names, so these imports register them.
from build_support import configure, run_pytest, stage_sources  # noqa: E402,F401

use_plugin("python.core")
use_plugin("python.distutils")

name = "security-audit-logs-service"
version = "2.0.0"
summary = "Security Audit Logging service"
description = "Protected activity records with indexed searches."
authors = [Author("Tracy Ghosn", "")]
license = "Educational use"
default_task = ["clean", "publish"]


@init
def set_properties(project):
    configure(project)
