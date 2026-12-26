#!/usr/bin/env python3
"""
BB_Run — bb_run.py
Valhalla Security Labs

Orchestrator for the BB_Run bug bounty pipeline.

Canonical stage order (NEVER deviates, regardless of --services input order):
    scope -> httpx -> nmap -> ffuf -> nikto -> nuclei -> zap -> sqli
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Optional

import yaml

from lib.runner import Runner
from lib.schema import ARTIFACTS
from stages import (
    stage01_scope,
    stage02_httpx,
    stage03_nmap,
    stage04_ffuf,
    stage05_nikto,
    stage06_nuclei,
    stage07_zap,
    stage08_sqli,
)


# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------

CANONICAL_ORDER = ["scope", "httpx", "nmap", "ffuf", "nikto", "nuclei", "zap", "sqli"]

STAGE_DEPS = {
    "scope":  None,
    "httpx":  "scope",
    "nmap":   "httpx",
    "ffuf":   "httpx",
    "nikto":  "httpx",
    "nuclei": "httpx",
    "zap":    "httpx",
    "sqli":   "httpx",
}

STAGE_LABELS = {
    "scope":  "Scope Expansion",
    "httpx":  "Live Host Discovery",
    "nmap":   "Port & Service Scan",
    "ffuf":   "URL Inventory",
    "nikto":  "Nikto Web Scan",
    "nuclei": "Nuclei Templates",
    "zap":    "ZAP Active Scan",
    "sqli":   "SQL Injection Audit",
}

STAGE_RUNES = {
    "scope":  "ᛋ",
    "httpx":  "ᚺ",
    "nmap":   "ᚾ",
    "ffuf":   "ᚠ",
    "nikto":  "ᚲ",
    "nuclei": "ᚢ",
    "zap":    "ᛉ",
    "sqli":   "ᛏ",
}


# -----------------------------------------------------------------------------
# Rich imports (degrade gracefully if missing)
# -----------------------------------------------------------------------------

try:
    from rich.console import Console
    from rich.live import Live
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.console import Group
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


# -----------------------------------------------------------------------------
# Palette — hex colors only (no theme, no parsing ambiguity)
# -----------------------------------------------------------------------------

PALETTE = {
    "purple":  "#9D4EDD",
    "red":     "#FF3B5C",
    "green":   "#3DDC84",
    "blue":    "#4A9EFF",
    "yellow":  "#FFD23F",
    "orange":  "#FF7A1A",
    "pink":    "#FF6EC7",
    "cyan":    "#3DF5FF",
    "dim":     "#6B6B7B",
    "gold":    "#E8B339",
    "white":   "#FFFFFF",
}


def c(name: str, bold: bool = False) -> str:
    hex_c = PALETTE.get(name, PALETTE["white"])
    return f"bold {hex_c}" if bold else hex_c


# -----------------------------------------------------------------------------
# Banner
# -----------------------------------------------------------------------------

BANNER_ART = r"""
                      ╔═══════════════════════════════════════╗
                      ║   ᚠ ᚢ ᚦ ᚨ ᚱ ᚲ ᚷ ᚹ ᚺ ᚾ ᛁ ᛃ ᛇ ᛈ ᛉ ᛊ ᛏ ᛒ ᛖ ᛗ ᛚ ᛜ ᛞ ᛟ   ║
                      ╚═══════════════════════════════════════╝

    ██████╗ ██████╗       ██████╗ ██╗   ██╗███╗   ██╗
    ██╔══██╗██╔══██╗     ██╔══██╗██║   ██║████╗  ██║
    ██████╔╝██████╔╝     ██████╔╝██║   ██║██╔██╗ ██║
    ██╔══██╗██╔══██╗     ██╔══██╗██║   ██║██║╚██╗██║
    ██████╔╝██████╔╝     ██║  ██║╚██████╔╝██║ ╚████║
    ╚═════╝ ╚═════╝      ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝

                    ⚔  V A L H A L L A  ⚔
                 S E C U R I T Y   L A B S
                 WEB: https://valhallasecuritylabs.com
                 GIT: https://github.com/BeardedVikingTX
            "Skál — and may your findings be plenty"

                  ✦ ᛟᛞᛁᚾ ᛒᛚᛖᛋᛋ ᛏᚺᛁᛋ ᚱᚢᚾ ✦
"""


def render_banner(console) -> None:
    color_names = [
        "purple", "blue", "cyan", "green",
        "yellow", "orange", "red", "pink",
    ]
    lines = BANNER_ART.splitlines()
    for i, line in enumerate(lines):
        if not line.strip():
            console.print()
            continue
        color_name = color_names[i % len(color_names)]
        console.print(line, style=c(color_name, bold=True), highlight=False)
        time.sleep(0.015)


# -----------------------------------------------------------------------------
# Argument parsing & stage resolution
# -----------------------------------------------------------------------------

def parse_stages(raw: Optional[str]) -> list[str]:
    if not raw or raw.strip().lower() == "all":
        return list(CANONICAL_ORDER)

    requested_raw = [s.strip().lower() for s in raw.split(",") if s.strip()]
    unknown = [s for s in requested_raw if s not in CANONICAL_ORDER]
    if unknown:
        print(f"Unknown stage(s): {', '.join(unknown)}", file=sys.stderr)
        print(f"Valid stages: {', '.join(CANONICAL_ORDER)}", file=sys.stderr)
        sys.exit(2)

    requested = set(requested_raw)
    return [s for s in CANONICAL_ORDER if s in requested]


def check_dependencies(stages: list[str], run_dir: Path) -> tuple[bool, list[str]]:
    dep_artifact = {
        "scope":  ARTIFACTS["full_scope"],
        "httpx":  ARTIFACTS["live_scope"],
        "nmap":   ARTIFACTS["live_scope"],
        "ffuf":   ARTIFACTS["live_scope"],
        "nikto":  ARTIFACTS["live_scope"],
        "nuclei": ARTIFACTS["live_scope"],
        "zap":    ARTIFACTS["live_scope"],
        "sqli":   ARTIFACTS["live_scope"],
    }

    missing: list[str] = []
    for stage in stages:
        dep = STAGE_DEPS[stage]
        if dep is None:
            continue
        if dep in stages:
            continue
        artifact = run_dir / dep_artifact[stage]
        if not artifact.exists():
            missing.append(
                f"Stage '{stage}' needs '{dep}' (missing {artifact.name} "
                f"in {run_dir}). Add '{dep}' to --services or run it first."
            )
    return (len(missing) == 0), missing


# -----------------------------------------------------------------------------
# Run directory setup
# -----------------------------------------------------------------------------

def make_run_dir(cfg: dict, domains_file: Path, run_dir_arg: Optional[str]) -> Path:
    if run_dir_arg:
        rd = Path(run_dir_arg).expanduser().resolve()
        rd.mkdir(parents=True, exist_ok=True)
        return rd

    runs_root = Path(
        cfg.get("paths", {}).get("runs_dir", "./runs")
    ).expanduser().resolve()
    runs_root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    rd = runs_root / f"{stamp}_{domains_file.stem}"
    rd.mkdir(parents=True, exist_ok=True)
    return rd


# -----------------------------------------------------------------------------
# Stage dispatch
# -----------------------------------------------------------------------------

def run_stage_dispatch(
    stage: str,
    runner: Runner,
    run_dir: Path,
    cfg: dict,
    force: bool,
) -> Optional[Path]:
    if stage == "scope":
        return stage01_scope.run_stage(
            runner, Path(cfg["_domains_file"]), run_dir, cfg, force=force
        )
    if stage == "httpx":
        return stage02_httpx.run_stage(
            runner, run_dir / ARTIFACTS["full_scope"], run_dir, cfg, force=force
        )
    if stage == "nmap":
        return stage03_nmap.run_stage(
            runner, run_dir / ARTIFACTS["live_scope"], run_dir, cfg, force=force
        )
    if stage == "ffuf":
        return stage04_ffuf.run_stage(
            runner, run_dir / ARTIFACTS["live_scope"], run_dir, cfg, force=force
        )
    if stage == "nikto":
        return stage05_nikto.run_stage(
            runner, run_dir / ARTIFACTS["live_scope"], run_dir, cfg, force=force
        )
    if stage == "nuclei":
        return stage06_nuclei.run_stage(
            runner, run_dir / ARTIFACTS["live_scope"], run_dir, cfg, force=force
        )
    if stage == "zap":
        return stage07_zap.run_stage(
            runner, run_dir / ARTIFACTS["live_scope"], run_dir, cfg, force=force
        )
    if stage == "sqli":
        return stage08_sqli.run_stage(
            runner, run_dir / ARTIFACTS["live_scope"], run_dir, cfg, force=force
        )
    raise ValueError(f"unknown stage: {stage}")


# -----------------------------------------------------------------------------
# HUD table
# -----------------------------------------------------------------------------

def build_hud_table(
    stage_status: dict[str, str],
    stages: list[str],
    run_dir: Path,
    elapsed: float,
) -> Table:
    table = Table(
        title=f"⚔  BB_Run  ⚔   {run_dir.name}",
        title_style=c("gold", bold=True),
        border_style=c("purple"),
        show_lines=False,
        expand=False,
        pad_edge=False,
    )
    table.add_column("ᚱ", justify="center", width=3)
    table.add_column("Stage", style=c("white", bold=True), min_width=18)
    table.add_column("Status", justify="left", min_width=20)
    table.add_column("Elapsed", justify="right", min_width=8)

    for stage in CANONICAL_ORDER:
        if stage not in stages:
            table.add_row(
                STAGE_RUNES[stage],
                Text(STAGE_LABELS[stage], style=c("dim")),
                Text("not requested", style=c("dim")),
                "",
            )
            continue

        status = stage_status.get(stage, "pending")
        if status == "running":
            status_text = Text("● running", style=c("yellow", bold=True))
        elif status == "done":
            status_text = Text("✓ done", style=c("green", bold=True))
        elif status == "error":
            status_text = Text("✗ error", style=c("red", bold=True))
        elif status == "skipped":
            status_text = Text("⊘ skipped", style=c("dim"))
        else:
            status_text = Text("○ pending", style=c("dim"))

        elapsed_str = f"{elapsed:5.1f}s" if status in ("running", "done") else ""

        table.add_row(
            Text(STAGE_RUNES[stage], style=c("cyan")),
            STAGE_LABELS[stage],
            status_text,
            elapsed_str,
        )

    return table


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(
        prog="bb_run",
        description="BB_Run — Automated Bug Bounty Pipeline (Valhalla Security Labs)",
    )
    ap.add_argument("--domains", required=True, help="Path to domains.txt")
    ap.add_argument(
        "--services",
        help="Comma-separated stages (default: all). "
             "Canonical order enforced automatically.",
    )
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--run-dir", help="Reuse an existing run directory")
    ap.add_argument(
        "--force", action="store_true",
        help="Re-run stages even if outputs exist",
    )
    ap.add_argument(
        "--no-hud", action="store_true",
        help="Disable the live HUD (plain logging only)",
    )
    args = ap.parse_args()

    cfg_path = Path(args.config).expanduser().resolve()
    if not cfg_path.exists():
        print(f"Config not found: {cfg_path}", file=sys.stderr)
        return 2
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))

    domains_file = Path(args.domains).expanduser().resolve()
    if not domains_file.exists():
        print(f"Domains file not found: {domains_file}", file=sys.stderr)
        return 2

    cfg["_domains_file"] = str(domains_file)
    stages = parse_stages(args.services)
    run_dir = make_run_dir(cfg, domains_file, args.run_dir)

    ok, missing = check_dependencies(stages, run_dir)
    if not ok:
        print("Dependency errors:", file=sys.stderr)
        for m in missing:
            print(f"  - {m}", file=sys.stderr)
        return 2

    console = Console(highlight=False) if (HAS_RICH and not args.no_hud) else None

    if console is not None:
        render_banner(console)
        console.print()
        console.print(
            Panel.fit(
                f"[{PALETTE['cyan']}]Run directory:[/] [bold]{run_dir}[/]\n"
                f"[{PALETTE['cyan']}]Stages       :[/] [bold]{', '.join(stages)}[/]\n"
                f"[{PALETTE['cyan']}]Domains file :[/] [bold]{domains_file}[/]\n"
                f"[{PALETTE['cyan']}]Force re-run :[/] [bold]{args.force}[/]",
                border_style=c("green"),
                title=f"[{PALETTE['gold']}]ᛟ ᛞ ᛁ ᚾ ᛟ ᛞ ᛁ ᚾ[/]",
            )
        )
    else:
        print(f"BB_Run — {run_dir}")
        print(f"Stages: {', '.join(stages)}")

    runner = Runner(run_dir, cfg, quiet=(console is not None))

    stage_status: dict[str, str] = {s: "pending" for s in stages}
    stage_elapsed: dict[str, float] = {}
    run_start = time.time()

    if console is not None:
        import threading

        stop_event = threading.Event()

        def hud_render():
            done = sum(1 for s in stages if stage_status.get(s) == "done")
            total = len(stages)
            elapsed = time.time() - run_start

            table = build_hud_table(stage_status, stages, run_dir, elapsed)
            progress_text = Text(
                f"\n  Progress: {done}/{total} stages  •  "
                f"Elapsed: {elapsed:.1f}s  •  "
                f"Press Ctrl+C to abort",
                style=c("dim"),
            )
            return Group(table, progress_text)

        def refresh_loop():
            while not stop_event.is_set():
                live.update(hud_render())
                time.sleep(0.15)

        live = Live(
            hud_render(),
            console=console,
            refresh_per_second=10,
            transient=False,
            vertical_overflow="visible",
        )
        live.start()
        refresh_thread = threading.Thread(target=refresh_loop, daemon=True)
        refresh_thread.start()
    else:
        live = None
        refresh_thread = None
        stop_event = None

    exit_code = 0
    try:
        for stage in stages:
            stage_status[stage] = "running"
            t0 = time.time()

            try:
                out_path = run_stage_dispatch(
                    stage, runner, run_dir, cfg, args.force
                )
                stage_status[stage] = "done"
                stage_elapsed[stage] = time.time() - t0
                if console is not None:
                    console.log(
                        f"[{PALETTE['green']}]✓[/] [bold]{stage}[/] "
                        f"→ [{PALETTE['cyan']}]{out_path}[/] "
                        f"[{PALETTE['dim']}]({stage_elapsed[stage]:.1f}s)[/]"
                    )
            except FileNotFoundError as e:
                stage_status[stage] = "error"
                exit_code = 1
                if console is not None:
                    console.log(
                        f"[{PALETTE['red']}]✗[/] [bold]{stage}[/] — {e}"
                    )
                else:
                    print(f"ERROR [{stage}]: {e}", file=sys.stderr)
                break
            except Exception as e:
                stage_status[stage] = "error"
                exit_code = 1
                if console is not None:
                    console.log(
                        f"[{PALETTE['red']}]✗[/] [bold]{stage}[/] "
                        f"— unexpected error: {e}"
                    )
                else:
                    print(f"ERROR [{stage}]: {e}", file=sys.stderr)
                import traceback
                traceback.print_exc()
                break
    except KeyboardInterrupt:
        if console is not None:
            console.log(f"[{PALETTE['yellow']}]⚡ Interrupted by user[/]")
        else:
            print("\nInterrupted by user.", file=sys.stderr)
        exit_code = 130
    finally:
        if console is not None and stop_event is not None:
            stop_event.set()
            if refresh_thread is not None:
                refresh_thread.join(timeout=1)
            live.stop()

    run_elapsed = time.time() - run_start
    if console is not None:
        console.print()
        done_stages = [s for s in stages if stage_status.get(s) == "done"]
        err_stages = [s for s in stages if stage_status.get(s) == "error"]
        summary = (
            f"[{PALETTE['green']}]✓ {len(done_stages)}/{len(stages)} "
            f"stages complete[/]\n"
            f"[{PALETTE['dim']}]Total time: {run_elapsed:.1f}s[/]\n"
            f"[{PALETTE['cyan']}]Run directory:[/] {run_dir}\n"
            f"[{PALETTE['cyan']}]Events log   :[/] "
            f"{run_dir / ARTIFACTS['events']}"
        )
        if err_stages:
            summary += (
                f"\n[{PALETTE['red']}]Failed stages: "
                f"{', '.join(err_stages)}[/]"
            )
        console.print(
            Panel(
                summary,
                border_style=c("gold") if exit_code == 0 else c("red"),
                title=(
                    f"[{PALETTE['gold']}]ᛋ ᚲ ᚨ ᛚ[/]"
                    if exit_code == 0
                    else f"[{PALETTE['red']}]ᛖ ᚱ ᚱ ᛟ ᚱ[/]"
                ),
            )
        )
    else:
        done_count = len([s for s in stages if stage_status.get(s) == "done"])
        print(f"\nDone: {done_count}/{len(stages)} stages, "
              f"{run_elapsed:.1f}s, run_dir={run_dir}")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
