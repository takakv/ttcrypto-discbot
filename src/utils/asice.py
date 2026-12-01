import asyncio
import hashlib
import os
import re
import tempfile
from typing import NamedTuple

from pathlib import Path

MAX_CONTAINER_SIZE = 10 * 1024 * 1024


class Signed(NamedTuple):
    name: str
    id_code: str
    sha256: str


async def verify(data: bytes) -> Signed | None:
    with tempfile.TemporaryDirectory() as tmp:
        container, out = Path(tmp) / "c.asice", Path(tmp) / "out"
        container.write_bytes(data)
        out.mkdir()

        proc = await asyncio.create_subprocess_exec(
            os.getenv("DIGIDOC_TOOL", "digidoc-tool"), "open", "--offline", "--nocolor",
            "--loglevel=0", "--validateOnExtract", f"--extractAll={out}", str(container),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            report = (await asyncio.wait_for(proc.communicate(), 120))[0].decode()
        except TimeoutError:
            proc.kill()
            raise

        files = list(out.iterdir())
        if proc.returncode != 0 or "\nSignatures (1):" not in report or len(files) != 1:
            return None
        sha256 = hashlib.sha256(files[0].read_bytes()).hexdigest()

    cert = re.search(r"Signing cert: (.+),(.+),(\d{11})", report)
    if cert is None:
        return None
    surname, given_names, id_code = cert.groups()
    return Signed(f"{given_names} {surname}", id_code, sha256)
