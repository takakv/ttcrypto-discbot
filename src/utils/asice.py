import asyncio
import base64
import hashlib
import os
import tempfile
import zipfile
from typing import NamedTuple

from cryptography import x509
from cryptography.x509.oid import NameOID
from pathlib import Path
from xml.etree import ElementTree

MAX_CONTAINER_SIZE = 10 * 1024 * 1024

DS = "{http://www.w3.org/2000/09/xmldsig#}"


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
        report = (await proc.communicate())[0].decode()

        files = list(out.iterdir())
        if proc.returncode != 0 or "\nSignatures (1):" not in report or len(files) != 1:
            return None
        sha256 = hashlib.sha256(files[0].read_bytes()).hexdigest()
        xml = zipfile.ZipFile(container).read("META-INF/signatures0.xml")

    der = ElementTree.fromstring(xml).findtext(f"{DS}Signature/{DS}KeyInfo/{DS}X509Data/{DS}X509Certificate")
    subject = {a.oid: a.value for a in x509.load_der_x509_certificate(base64.b64decode(der)).subject}

    serial = subject.get(NameOID.SERIAL_NUMBER, "")
    if not serial.startswith("PNOEE-"):
        return None
    return Signed(f"{subject[NameOID.GIVEN_NAME]} {subject[NameOID.SURNAME]}",
                  serial.removeprefix("PNOEE-"), sha256)
