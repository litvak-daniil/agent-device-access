"""Virtual Linux devices in Docker for a hub: the owner adds each one, and its node joins and runs in a container of its
own, which Docker restarts, until `down` removes it from the hub and from Docker.

    export DEVICE_ACCESS_TEST_HUB=<hub link> DEVICE_ACCESS_TEST_OWNER_FILE=<owner.json>
    uv run python -m tests.flow.fleet up --state <dir> vdev-1 vdev-2
    uv run python -m tests.flow.fleet down --state <dir> vdev-1 vdev-2

The state dir keeps the owner's CLI login and the built binary; a device's node state is the Docker volume
device-access-<name>. Docker runs Linux on this machine's architecture (colima on a Mac). Every call goes to a
transcript under tests/flow/transcripts/.
"""

import argparse
import logging
import os
import shlex
import subprocess
import sys
from pathlib import Path

from tests.flow.actors import CALL_TIMEOUT_S, CliUser, invite_of
from tests.flow.build import build, host_platform, sha256_of
from tests.flow.hub_flow import HUB_ENV, OWNER_FILE_ENV, STAND_IN_DOWNLOAD, HubSettings
from tests.flow.transcript import Transcript

IMAGE = "device-access-virtual-device"
DOCKERFILE = """FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates procps \\
 && rm -rf /var/lib/apt/lists/*
COPY device-access /usr/local/bin/device-access
"""
NODE_DIR = "/var/lib/device-access"
DOCKER_TIMEOUT_S = 600.0
VERSION = "virtual"

logger = logging.getLogger("fleet")


def container_of(device: str) -> str:
    return f"device-access-{device}"


class Fleet:
    def __init__(self, state: Path, transcript: Transcript) -> None:
        settings = HubSettings.from_env()
        transcript.hide(settings.owner_password)
        self.settings, self.state, self.transcript = settings, state, transcript
        self.owner = CliUser("owner", self._owner_binary(), state / "owner", transcript)

    def _owner_binary(self) -> Path:
        directory = self.state / "bin"
        directory.mkdir(parents=True, exist_ok=True)
        return build(*host_platform(), VERSION, directory)

    def _docker(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        done = self.transcript.run(
            ["docker", *args], ["docker", *args], env=dict(os.environ), stdin=stdin, timeout_s=DOCKER_TIMEOUT_S
        )
        if done.returncode != 0:
            raise RuntimeError(f"docker {shlex.join(args)} exited {done.returncode}: {done.stderr.strip()}")
        return done

    def _owner(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        done = self.owner.run(*args, stdin=stdin, timeout_s=CALL_TIMEOUT_S)
        if done.returncode != 0:
            raise RuntimeError(f"device-access {args[0]} exited {done.returncode}: {done.stderr.strip()}")
        return done

    def log_in(self) -> None:
        stdin = f"{self.settings.owner_email}\n{self.settings.owner_password}\n"
        self._owner("login", "--password", self.settings.link, stdin=stdin)

    def build_image(self) -> str:
        """The node's image for Docker's own platform, tagged with the binary's sha256: a rebuild is a new tag."""
        context = self.state / "image"
        context.mkdir(parents=True, exist_ok=True)
        binary = build("linux", host_platform()[1], VERSION, context)
        binary.rename(context / "device-access")
        (context / "Dockerfile").write_text(DOCKERFILE)
        tag = f"{IMAGE}:{sha256_of(context / 'device-access')[:12]}"
        self._docker("build", "--quiet", "--tag", tag, str(context))
        return tag

    def up(self, device: str, image: str, kinds: str) -> None:
        added = self._owner("add", device, "--kinds", kinds, "--download-url", STAND_IN_DOWNLOAD, "--sha256", "0" * 64)
        invite = self.transcript.hide(invite_of(added.stdout))
        volume = f"{container_of(device)}:{NODE_DIR}"
        self._docker(
            "run",
            "--rm",
            "-i",
            "-v",
            volume,
            image,
            "device-access",
            "join",
            "-",
            "--dir",
            NODE_DIR,
            "--no-service",
            stdin=invite + "\n",
        )
        self._docker(
            "run",
            "-d",
            "--name",
            container_of(device),
            "--hostname",
            device,
            "--restart",
            "unless-stopped",
            "-v",
            volume,
            image,
            "device-access",
            "run",
            "--dir",
            NODE_DIR,
        )

    def down(self, device: str) -> None:
        self._owner("remove", device)
        self._docker("rm", "--force", container_of(device))
        self._docker("volume", "rm", container_of(device))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["up", "down"])
    parser.add_argument("devices", nargs="+")
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--kinds", default="info,exec")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    replay = f'{HUB_ENV}="${HUB_ENV}" {OWNER_FILE_ENV}="${OWNER_FILE_ENV}" uv run python -m tests.flow.fleet'
    transcript = Transcript.for_run(f"fleet-{args.action}", f"{replay} {shlex.join(sys.argv[1:])}")
    try:
        fleet = Fleet(args.state, transcript)
        fleet.log_in()
        if args.action == "up":
            image = fleet.build_image()
            for device in args.devices:
                fleet.up(device, image, args.kinds)
        else:
            for device in args.devices:
                fleet.down(device)
    finally:
        logger.info("transcript: %s", transcript.write())
    return 0


if __name__ == "__main__":
    sys.exit(main())
