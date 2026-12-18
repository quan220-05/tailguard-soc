from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shutil
import subprocess
import sys
import time
from urllib.parse import urlparse

import uvicorn

from tailguard.agents.linux.runner import LinuxNucSensor
from tailguard.agents.windows.runner import WindowsAgent
from tailguard.ai.worker import AiTriageWorker
from tailguard.common.config import load_settings
from tailguard.common.network import SocApiClient
from tailguard.detection.simulator import build_demo_events


def _configure_logging() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def _cmd_core(args: argparse.Namespace) -> None:
    settings = load_settings()
    host = args.host or settings.bind_host
    port = args.port or settings.bind_port
    uvicorn.run(
        "tailguard.core.app:create_app",
        factory=True,
        host=host,
        port=port,
        reload=False,
    )


def _cmd_worker(args: argparse.Namespace) -> None:
    worker = AiTriageWorker(load_settings())
    if args.once or args.max_tickets > 0:
        worker.run_batch(1 if args.once else args.max_tickets)
        return
    try:
        worker.run_forever(poll_interval=args.poll_interval)
    except KeyboardInterrupt:
        logging.getLogger("tailguard.cli").info("AI worker stopped.")


def _cmd_agent_win(args: argparse.Namespace) -> None:
    agent = WindowsAgent(load_settings(), init_baseline=args.init_baseline)
    try:
        agent.run()
    except KeyboardInterrupt:
        logging.getLogger("tailguard.cli").info("Windows agent stopped.")


def _cmd_agent_linux(args: argparse.Namespace) -> None:
    sensor = LinuxNucSensor(load_settings(), init_baseline=args.init_baseline)
    try:
        asyncio.run(sensor.run())
    except KeyboardInterrupt:
        logging.getLogger("tailguard.cli").info("Linux sensor stopped.")


def _cmd_simulate(args: argparse.Namespace) -> None:
    settings = load_settings()
    client = SocApiClient(
        base_url=args.url or settings.soc_core_url,
        api_key=args.api_key or settings.api_key,
    )
    data = client.send_events(build_demo_events())
    print(f"Sent {data['received']} simulated events -> {client.base_url}")
    print(f"Matched rules: {data['matched_rules']}")
    print(f"Tickets created: {data['tickets_created']}")
    if data["tickets_updated"]:
        print(f"Tickets updated (dedup): {data['tickets_updated']}")


def _cmd_demo(args: argparse.Namespace) -> None:
    logger = logging.getLogger("tailguard.demo")
    settings = load_settings()
    port = args.port or settings.bind_port
    env = os.environ.copy()
    env["SOC_BIND_HOST"] = "127.0.0.1"
    env["SOC_BIND_PORT"] = str(port)
    env["SOC_CORE_URL"] = f"http://127.0.0.1:{port}"
    env["SOC_AUTO_SEED_DEMO"] = "true"

    children: list[subprocess.Popen] = []
    try:
        # 1. Start SOC Core & Web Console FIRST so http://127.0.0.1:8080 is live in ~2s
        logger.info("Starting TailGuard-SOC Core & Dashboard on http://127.0.0.1:%d ...", port)
        core_proc = subprocess.Popen(
            [sys.executable, "-m", "tailguard", "core", "--host", "127.0.0.1", "--port", str(port)],
            env=env,
        )
        children.append(core_proc)
        time.sleep(2.0)

        # 2. Start Windows Endpoint Agent (if on Windows)
        if os.name == "nt":
            logger.info("Starting Windows Endpoint & Port Agent...")
            win_proc = subprocess.Popen(
                [sys.executable, "-m", "tailguard", "agent-win"],
                env=env,
            )
            children.append(win_proc)

        # 3. Start LM Studio & load Gemma 4 12B (unless --no-lms)
        if not args.no_lms:
            lms_bin = shutil.which("lms")
            if lms_bin:
                llm_port = urlparse(settings.llm_base_url).port or 1234
                logger.info("Starting LM Studio server on port %d...", llm_port)
                subprocess.run([lms_bin, "server", "start", "--port", str(llm_port)], check=False)
                logger.info("Loading %s (context=4096) onto GPU...", settings.llm_model)
                subprocess.run(
                    [lms_bin, "load", settings.llm_model, "--context-length", "4096", "-y"],
                    check=False,
                )
            else:
                logger.warning("LM Studio CLI ('lms') not found on PATH; assuming LLM server is already running.")

        # 4. Start Gemma 4 12B AI Triage Worker
        logger.info("Starting Gemma 4 12B AI Triage Worker...")
        worker_proc = subprocess.Popen(
            [sys.executable, "-m", "tailguard", "worker", "--poll-interval", "2.0"],
            env=env,
        )
        children.append(worker_proc)

        logger.info(
            "TailGuard-SOC Live Stack RUNNING | Dashboard: http://127.0.0.1:%d | API Key: %s",
            port,
            settings.api_key,
        )
        while True:
            time.sleep(2.0)
            if core_proc.poll() is not None:
                logger.error("SOC Core exited with code %s", core_proc.returncode)
                break
    except KeyboardInterrupt:
        logger.info("Shutting down TailGuard-SOC demo stack...")
    finally:
        for proc in children:
            if proc.poll() is None:
                proc.terminate()
        for proc in children:
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tailguard",
        description="TailGuard-SOC — Distributed 24/7 Edge SOC & Local Gemma 4 12B Triage",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_core = sub.add_parser("core", help="Run 24/7 SOC Core API & Web Console")
    p_core.add_argument("--host", default="")
    p_core.add_argument("--port", type=int, default=0)
    p_core.set_defaults(func=_cmd_core)

    p_worker = sub.add_parser("worker", help="Run Main PC Gemma 4 12B AI Triage Worker")
    p_worker.add_argument("--once", action="store_true")
    p_worker.add_argument("--max-tickets", type=int, default=0)
    p_worker.add_argument("--poll-interval", type=float, default=3.0)
    p_worker.set_defaults(func=_cmd_worker)

    p_win = sub.add_parser("agent-win", help="Run Windows Endpoint & Port Agent")
    p_win.add_argument("--init-baseline", action="store_true")
    p_win.set_defaults(func=_cmd_agent_win)

    p_lnx = sub.add_parser("agent-linux", help="Run Ubuntu NUC Exit-Node Passive Sensor")
    p_lnx.add_argument("--init-baseline", action="store_true")
    p_lnx.set_defaults(func=_cmd_agent_linux)

    p_sim = sub.add_parser("simulate", help="Send 6 realistic simulated attack scenarios")
    p_sim.add_argument("--url", default="")
    p_sim.add_argument("--api-key", default="")
    p_sim.set_defaults(func=_cmd_simulate)

    p_demo = sub.add_parser(
        "demo", help="Launch all-in-one local stack (Core + Windows Agent + LM Studio Gemma 4 + AI Worker)"
    )
    p_demo.add_argument("--port", type=int, default=0)
    p_demo.add_argument("--no-lms", action="store_true", help="Skip auto-starting LM Studio CLI")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> None:
    _configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)
