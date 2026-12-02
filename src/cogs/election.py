import asyncio
import io
import json
import logging
import os
import re
import shutil
import time
from datetime import datetime, UTC

import nextcord
from dotenv import load_dotenv
from nextcord import slash_command, Interaction, SlashOption, Attachment
from nextcord.ext import commands, application_checks
from nextcord.ext.application_checks import ApplicationMissingPermissions
from pathlib import Path
from pyivxv.crypto.keys import PublicKey

from src.utils.election import (
    MAX_BALLOT_SIZE, BallotError, generate_keys, load_keys, election_id, parse_ballot, decrypt_ballots,
)

load_dotenv()
GUILD_IDS = [int(os.getenv("GUILD_ID"))]

SERVER_DATA_DIR = Path("serverdata")

ELECTION_DIR = SERVER_DATA_DIR / "election"
ELECTION_KEY_FILE = ELECTION_DIR / "key.pem"
ELECTION_PUB_FILE = ELECTION_DIR / "pub.pem"
BALLOTS_DIR = ELECTION_DIR / "ballots"

CLOSED_ELECTIONS_DIR = SERVER_DATA_DIR / "elections"

ELECTION_ID_RE = re.compile(r"[A-Za-z0-9_.-]+")


def _ongoing_election_id() -> str | None:
    if not ELECTION_PUB_FILE.is_file():
        return None
    return election_id(PublicKey.from_public_bytes(ELECTION_PUB_FILE.read_bytes()))


def _pub_file(pub_pem: bytes, eid: str) -> nextcord.File:
    return nextcord.File(io.BytesIO(pub_pem), filename=f"{eid}-pub.pem")


def _format_tally(tally) -> str:
    width = max((len(str(count)) for count in tally.values()), default=1)
    return "".join(f"{count:>{width}}  {vote!r}\n" for vote, count in tally.most_common())


class Election(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @slash_command(name="election", description="IVXV-style election.", guild_ids=GUILD_IDS)
    async def election(self, interaction: Interaction):
        pass

    @election.subcommand(description="Generate an election key and open the election.")
    @application_checks.has_guild_permissions(administrator=True)
    async def init(self, interaction: Interaction,
                   eid: str = SlashOption("election_id", "The election identifier.",
                                          min_length=1, max_length=32)):
        if ELECTION_ID_RE.fullmatch(eid) is None:
            await interaction.send("The election ID may only contain letters, digits, `_`, `.` and `-`.",
                                   ephemeral=True)
            return

        ongoing = _ongoing_election_id()
        if ongoing is not None:
            await interaction.send(f"Election `{ongoing}` is still ongoing.", ephemeral=True)
            return

        sk_pem, pub_pem = generate_keys(eid)

        BALLOTS_DIR.mkdir(parents=True, exist_ok=True)
        ELECTION_KEY_FILE.write_bytes(sk_pem)
        os.chmod(ELECTION_KEY_FILE, 0o600)

        ELECTION_PUB_FILE.write_bytes(pub_pem)
        logging.info(f"Opened election '{eid}'")

        await interaction.send(f"Election `{eid}` is open.", file=_pub_file(pub_pem, eid))

    @election.subcommand(description="Submit an encrypted ballot.")
    async def submit(self, interaction: Interaction,
                     ballot: Attachment = SlashOption(description="The DER-encoded encrypted ballot.")):
        user_id = interaction.user.id
        if ballot.size > MAX_BALLOT_SIZE:
            await interaction.send("The file is too large to be a ballot.", ephemeral=True)
            return

        try:
            data = await ballot.read()
        except Exception:
            await interaction.send("Failed to read the attachment.", ephemeral=True)
            return

        if not ELECTION_PUB_FILE.is_file():
            await interaction.send("No election is ongoing.", ephemeral=True)
            return

        try:
            parse_ballot(data)
        except BallotError as e:
            logging.info(f"Rejected ballot from user '{user_id}': {e}")
            await interaction.send("Ballot rejected.", ephemeral=True)
            return

        (BALLOTS_DIR / f"{time.time_ns()}-{user_id}.der").write_bytes(data)
        await interaction.send("Ballot accepted.", ephemeral=True)

    @election.subcommand(description="Show the ongoing election and its public key.")
    async def status(self, interaction: Interaction):
        if not ELECTION_PUB_FILE.is_file():
            await interaction.send("No election is ongoing.", ephemeral=True)
            return

        pub_pem = ELECTION_PUB_FILE.read_bytes()
        eid = election_id(PublicKey.from_public_bytes(pub_pem))
        total = sum(1 for _ in BALLOTS_DIR.glob("*.der"))
        own = sum(1 for _ in BALLOTS_DIR.glob(f"*-{interaction.user.id}.der"))

        await interaction.send(
            f"Election `{eid}`: {total} ballot(s) submitted, {own} by you.",
            file=_pub_file(pub_pem, eid), ephemeral=True)

    @election.subcommand(description="Close the election.")
    @application_checks.has_guild_permissions(administrator=True)
    async def finish(self, interaction: Interaction):
        eid = _ongoing_election_id()
        if eid is None:
            await interaction.send("No election is ongoing.", ephemeral=True)
            return

        closed = CLOSED_ELECTIONS_DIR / f"{eid}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
        CLOSED_ELECTIONS_DIR.mkdir(parents=True, exist_ok=True)
        ELECTION_DIR.rename(closed)
        logging.info(f"Closed election '{eid}'")

        await interaction.response.defer()

        pub_pem = (closed / ELECTION_PUB_FILE.name).read_bytes()
        sk = load_keys((closed / ELECTION_KEY_FILE.name).read_bytes(), pub_pem)
        ballots = [p.read_bytes() for p in sorted((closed / BALLOTS_DIR.name).glob("*.der"))]

        try:
            proofs, tally = await asyncio.to_thread(decrypt_ballots, sk, ballots)
        except Exception:
            logging.exception(f"Failed to decrypt the ballots of election '{eid}'")
            await interaction.send(f"Failed to decrypt the ballots. They are kept in `{closed}`.")
            return

        proofs_json = json.dumps(proofs, indent=2).encode()
        tally_txt = _format_tally(tally).encode()

        await interaction.send(
            f"Election `{eid}` is closed: {len(ballots)} ballot(s).",
            files=[
                _pub_file(pub_pem, eid),
                nextcord.File(io.BytesIO(proofs_json), filename=f"{eid}-proof"),
                nextcord.File(io.BytesIO(tally_txt), filename=f"{eid}-tally.txt"),
            ])

        shutil.rmtree(closed)

    @init.error
    @finish.error
    async def admin_error(self, interaction: Interaction, error):
        if isinstance(error, ApplicationMissingPermissions):
            await interaction.send("Unauthorised.", ephemeral=True)
