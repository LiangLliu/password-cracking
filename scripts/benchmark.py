#!/usr/bin/env python3
"""Measure complete digit-mask searches against committed fixtures; emit JSON."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
CASES = [
    ("ZIP ZipCrypto", "test.zip", 8),
    ("ZIP AES", "test_aes.zip", 5),
    ("PDF RC4", "test.pdf", 6),
    ("PDF AES-256 R6", "test_r6.pdf", 4),
    ("Office Agile", "test.docx", 3),
]

def cpu_model():
    if platform.system() == "Darwin":
        result = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True)
        if result.returncode == 0:
            return result.stdout.strip()
    return platform.processor() or None

def measure(binary, fixture, length, threads):
    command = [str(binary), "-t", str(threads), "-f", str(ROOT / "examples" / fixture), "mask", "-m", "?d" * length]
    started = time.perf_counter()
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    elapsed = time.perf_counter() - started
    attempts = re.search(r"^Attempts:\s*([0-9,]+)", result.stdout, re.MULTILINE)
    speed = re.search(r"^Speed:\s*([0-9.]+)", result.stdout, re.MULTILINE)
    if result.returncode != 1 or not attempts or not speed:
        raise RuntimeError(f"Benchmark failed: {command}\n{result.stdout}\n{result.stderr}")
    attempts = int(attempts[1].replace(",", ""))
    if attempts != 10 ** length:
        raise RuntimeError(f"Incomplete search: {attempts} != {10 ** length}")
    return {"attempts": attempts, "wall_seconds": elapsed, "engine_passwords_per_second": float(speed[1])}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/password-cracking")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.threads <= 4096:
        parser.error("runs must be positive and threads must be between 1 and 4096")
    binary = args.binary.resolve()
    version = subprocess.run([str(binary), "--version"], check=True, capture_output=True, text=True).stdout.strip()
    compiler = subprocess.run(["rustc", "--version"], check=True, capture_output=True, text=True).stdout.strip()
    report = {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "binary": str(binary), "version": version, "rustc": compiler,
        "platform": platform.platform(), "architecture": platform.machine(),
        "cpu_model": cpu_model(), "logical_cpus": os.cpu_count(),
        "threads": args.threads, "runs": args.runs, "profile": "release",
        "strategy": "complete digit-mask search; one warm-up per fixture",
        "results": [],
    }
    for name, fixture, length in CASES:
        measure(binary, fixture, length, args.threads)
        samples = [measure(binary, fixture, length, args.threads) for _ in range(args.runs)]
        report["results"].append({
            "format": name, "fixture": fixture, "mask": "?d" * length,
            "median_engine_passwords_per_second": statistics.median(s["engine_passwords_per_second"] for s in samples),
            "median_wall_seconds": statistics.median(s["wall_seconds"] for s in samples),
            "samples": samples,
        })
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")

if __name__ == "__main__":
    main()
