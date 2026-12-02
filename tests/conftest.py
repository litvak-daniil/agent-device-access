import subprocess

import pytest

SECURITY = "/usr/bin/security"
ITEM_NOT_FOUND = 44


def delete_service(service: str) -> None:
    """Delete every item of a Keychain service of the tests' own."""
    for _ in range(100):
        deleted = subprocess.run([SECURITY, "delete-generic-password", "-s", service], capture_output=True, check=False)
        if deleted.returncode == ITEM_NOT_FOUND:
            return
        if deleted.returncode != 0:
            raise RuntimeError(f"security could not delete an item of {service} (exit {deleted.returncode})")
    raise RuntimeError(f"{service} still has items after 100 deletions")


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--flow-run", type=int, help="number of this flow, live or quick-start run; names its transcripts")
