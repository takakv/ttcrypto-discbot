import hashlib
import io
import logging
import os
from datetime import datetime, UTC

import nextcord
from dotenv import load_dotenv
from nextcord import slash_command, Interaction, SlashOption
from nextcord.ext import commands

from src.utils import asice, userdata
from src.utils.agreement import COURSE, build_agreement_pdf
from src.utils.database import Consent

load_dotenv()
GUILD_IDS = [int(os.getenv("GUILD_ID"))]

CONSENT_DIR = userdata.USER_DATA_DIR / "consent"

SIGNING_HELP = "Digitally sign the PDF and submit the `.asice` container with `/consent submit`."


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def issue_agreement(user_id: int, name: str, id_code: str) -> bytes:
    pdf = build_agreement_pdf(name, id_code)

    record = Consent.get_or_none(Consent.user_id == user_id) or Consent(user_id=user_id)
    record.name = name
    record.id_code = id_code
    record.sha256 = hashlib.sha256(pdf).hexdigest()
    record.issued_at = _now()
    record.accepted_at = None
    record.save()

    return pdf


def agreement_file(pdf: bytes, uni_id: str) -> nextcord.File:
    return nextcord.File(io.BytesIO(pdf), filename=f"consent_{uni_id}.pdf")


class ConsentAgreement(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        CONSENT_DIR.mkdir(parents=True, exist_ok=True)

    @slash_command(name="consent", description=f"Consent agreement for the {COURSE} i-voting test.",
                   guild_ids=GUILD_IDS)
    async def consent(self, interaction: Interaction):
        pass

    @consent.subcommand(description="Get your consent agreement to sign.")
    async def request(self, interaction: Interaction,
                      idc: str = SlashOption("idcode", "Your Estonian ID code.",
                                             min_length=11, max_length=11)):
        user_id = interaction.user.id
        student = userdata.load(user_id)
        if student is None:
            await interaction.send("You need to register first with `/account`.", ephemeral=True)
            return

        if not idc.isdigit():
            await interaction.send("The ID code must be exactly 11 digits.", ephemeral=True)
            return

        record = Consent.get_or_none(Consent.user_id == user_id)
        if record is not None and record.accepted_at is not None:
            await interaction.send("Your consent is already accepted.", ephemeral=True)
            return

        pdf = issue_agreement(user_id, student.name.upper(), idc)
        logging.info(f"Issued consent agreement to user '{user_id}' ({student.uni_id})")

        await interaction.send(
            SIGNING_HELP,
            file=agreement_file(pdf, student.uni_id), ephemeral=True)

    @consent.subcommand(description="Submit your digitally signed consent agreement.")
    async def submit(self, interaction: Interaction,
                     container: nextcord.Attachment = SlashOption(
                         "container", "The signed .asice container.")):
        user_id = interaction.user.id
        student = userdata.load(user_id)
        record = Consent.get_or_none(Consent.user_id == user_id)
        if student is None or record is None:
            await interaction.send("Request your agreement first with `/consent request`.",
                                   ephemeral=True)
            return

        if record.accepted_at is not None:
            await interaction.send("Your consent is already accepted.", ephemeral=True)
            return

        if not container.filename.lower().endswith(".asice"):
            await interaction.send("Submit an `.asice` container.", ephemeral=True)
            return

        if container.size > asice.MAX_CONTAINER_SIZE:
            await interaction.send("The file is too large.", ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        data = await container.read()

        try:
            signed = await asice.verify(data)
        except Exception:
            logging.exception(f"Could not validate consent container from user '{user_id}'")
            await interaction.send("Internal error validating the signature.", ephemeral=True)
            return

        if signed is None:
            await interaction.send("Rejected: signature validation failed.", ephemeral=True)
            return

        if signed.sha256 != record.sha256:
            await interaction.send("Rejected: the signed PDF does not match the issued PDF's hash.",
                                   ephemeral=True)
            return

        if signed.id_code != record.id_code:
            await interaction.send(
                "Rejected: the signer's ID code does not match the one in the PDF.",
                ephemeral=True)
            return

        if signed.name != record.name:
            pdf = issue_agreement(user_id, signed.name, record.id_code)
            logging.info(f"Reissued consent agreement to user '{user_id}' ({student.uni_id}): "
                         f"name '{record.name}' -> '{signed.name}'")
            await interaction.send(
                f"The name in the PDF does not match your certificate (**{signed.name}**). "
                f"Here is a corrected one. {SIGNING_HELP}",
                file=agreement_file(pdf, student.uni_id), ephemeral=True)
            return

        (CONSENT_DIR / f"{user_id}.asice").write_bytes(data)
        record.accepted_at = _now()
        record.save()
        logging.info(f"Accepted signed consent from user '{user_id}' ({student.uni_id})")

        await interaction.send("Consent accepted.", ephemeral=True)
