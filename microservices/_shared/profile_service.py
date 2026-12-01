"""Profile one service before and after its optimization. Run from a service directory.

profiling/workload.py provides the workload and the original Sprint I code. Each
version runs in a new process with a new temporary database and identical data.
The two results must be equal, or the comparison stops with an error.
"""

import argparse
import cProfile
import gc
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import pstats
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[2]
SERVICE_DIRECTORY = Path.cwd()
RESULTS = SERVICE_DIRECTORY / "profiling" / "results"
ROUNDS = 15
# Differences smaller than this are treated as measurement noise.
NOISE_PERCENT = 5


def load_workload():
    specification = importlib.util.spec_from_file_location(
        "workload", SERVICE_DIRECTORY / "profiling" / "workload.py")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def measure_time(run):
    times = []
    for _ in range(ROUNDS):
        gc.collect()
        started = time.perf_counter()
        run()
        times.append((time.perf_counter() - started) * 1000)
    return times


def profile_cpu(run, output):
    profiler = cProfile.Profile()
    profiler.runcall(run)
    text = io.StringIO()
    statistics_report = pstats.Stats(profiler, stream=text).strip_dirs()
    for order in ("cumulative", "tottime"):
        statistics_report.sort_stats(order).print_stats(20)
    (output / "cpu.txt").write_text(text.getvalue(), encoding="utf-8")


def profile_lines(run, functions, output):
    from line_profiler import LineProfiler
    profiler = LineProfiler(*functions)
    profiler.runcall(run)
    text = io.StringIO()
    profiler.print_stats(stream=text, output_unit=1e-3)
    (output / "lines.txt").write_text(text.getvalue(), encoding="utf-8")


def profile_memory_by_line(run, functions, output):
    from memory_profiler import LineProfiler, show_results
    profiler = LineProfiler(backend="psutil")
    for function in functions:
        profiler.add_function(function)
    profiler.enable_by_count()
    try:
        run()
    finally:
        profiler.disable_by_count()
    with open(output / "memory.txt", "w", encoding="utf-8") as stream:
        stream.write("Note: memory_profiler adds Increment values together across repeated calls and loops, "
                     "so they can be very large or negative. Use the Mem usage column, and see "
                     "comparison.md for repeatable peak memory values.\n\n")
        show_results(profiler, stream=stream, precision=3)


def measure_peak_memory(run):
    """Peak Python allocations, which are far more repeatable than process memory."""
    gc.collect()
    tracemalloc.start()
    try:
        result = run()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    del result
    return peak / 1024


def profile_variant(variant, output):
    sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
    with tempfile.TemporaryDirectory(prefix="sprint2-profile-", ignore_cleanup_errors=True) as directory:
        # This must be set before the import, so profiling can never open the real database.
        os.environ["DATABASE_PATH"] = str(Path(directory) / "profile.db")
        for name in ("SERVICE_NAME", "REDIS_URL", "NOTIFICATION_PROVIDER_ENABLED"):
            os.environ.pop(name, None)
        from app import app
        from database import get_db

        workload = load_workload()
        with app.app_context():
            with get_db() as db:
                workload.seed(db)
                if variant == "before":
                    workload.restore_baseline(db)
            run = workload.run
            # The first run also fills SQLite's page cache, so later runs are comparable.
            result = json.dumps(run(), sort_keys=True, default=str)
            statements = []
            get_db().set_trace_callback(statements.append)
            run()
            get_db().set_trace_callback(None)
            times = measure_time(run)
            peak = measure_peak_memory(run)
            functions = workload.profiled_functions()
            profile_cpu(run, output)
            profile_lines(run, functions, output)
            profile_memory_by_line(run, functions, output)
            get_db().rollback()

    (output / "summary.json").write_text(json.dumps({
        "variant": variant, "result_sha256": sha256(result.encode("utf-8")).hexdigest(),
        "median_ms": statistics.median(times), "fastest_ms": min(times), "slowest_ms": max(times),
        "peak_python_memory_kib": peak, "sql_statements": len(statements),
    }, indent=2), encoding="utf-8")


def describe(before, after):
    if before == 0:
        return "no change" if after == 0 else "increased"
    change = (after - before) / before * 100
    if abs(change) < NOISE_PERCENT:
        return f"{change:+.1f}% (no clear change)"
    return f"{change:+.1f}% ({'improved' if change < 0 else 'worse'})"


def compare(workload, before, after):
    rows = [("Median time (ms)", "median_ms"), ("Fastest time (ms)", "fastest_ms"),
            ("Slowest time (ms)", "slowest_ms"),
            ("Peak Python memory (KiB)", "peak_python_memory_kib"), ("SQL statements", "sql_statements")]
    lines = [
        f"# {workload.SERVICE}: before and after optimization", "",
        f"- **Workload:** {workload.WORKLOAD}",
        f"- **Optimization:** {workload.OPTIMIZATION}",
        f"- **Environment:** {platform.platform()}, Python {platform.python_version()}, "
        f"SQLite {sqlite3.sqlite_version}, {os.cpu_count()} logical CPUs",
        f"- **Method:** {ROUNDS} timed rounds after one warm-up round, with each version in its own process "
        "and no profiler attached while timing",
        "- **Results:** identical for both versions (compared using SHA-256)", "",
        "| Measurement | Before | After | Change |", "| --- | ---: | ---: | --- |",
    ]
    for label, key in rows:
        lines.append(f"| {label} | {before[key]:,.2f} | {after[key]:,.2f} | {describe(before[key], after[key])} |")
    lines += [
        "", f"A change below {NOISE_PERCENT}% is treated as noise. Timings vary with other activity on the "
        "computer. Peak memory counts Python allocations only, not memory used inside SQLite. Line and "
        "memory profilers add overhead, so use their output to find expensive lines, not to compare totals.",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--variant", choices=("before", "after"), help=argparse.SUPPRESS)
    variant = parser.parse_args().variant
    if not (SERVICE_DIRECTORY / "profiling" / "workload.py").is_file():
        sys.exit("Run this command from a service directory")
    if variant:
        output = RESULTS / variant
        output.mkdir(parents=True, exist_ok=True)
        profile_variant(variant, output)
        return

    summaries = {}
    for name in ("before", "after"):
        print(f"Profiling: {name} optimization", flush=True)
        subprocess.run([sys.executable, __file__, "--variant", name], cwd=SERVICE_DIRECTORY, check=True)
        summaries[name] = json.loads((RESULTS / name / "summary.json").read_text(encoding="utf-8"))
    if summaries["before"]["result_sha256"] != summaries["after"]["result_sha256"]:
        sys.exit("The optimized code returned a different result, so the comparison is not valid")

    # Only the descriptions are needed here, but loading them also imports the application.
    sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
    report = compare(load_workload(), summaries["before"], summaries["after"])
    (RESULTS / "comparison.md").write_text(report, encoding="utf-8")
    print("\n" + report)
    print(f"Detailed CPU, line, and memory output: {RESULTS}")


if __name__ == "__main__":
    main()
