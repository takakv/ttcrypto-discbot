import secrets
from typing import NamedTuple

from fastecdsa.curve import P384
from fastecdsa.encoding.sec1 import SEC1Encoder, InvalidSEC1PublicKey
from fastecdsa.point import Point
from nextcord import slash_command, Interaction, SlashOption
from nextcord.ext import commands

CURVE = P384


class Session(NamedTuple):
    h: Point
    u: Point  # The prover's commitment
    c: int  # The verifier's challenge


def verify_interactive(h: Point, u: Point, c: int, z: int) -> bool:
    return z * CURVE.G == u + c * h


def parse_point(s: str) -> Point:
    try:
        return SEC1Encoder().decode_public_key(bytes.fromhex(s.strip()), CURVE)
    except InvalidSEC1PublicKey as e:
        raise ValueError(str(e)) from e


def parse_scalar(s: str) -> int:
    i = int(s.strip(), 16)
    if not 0 <= i < CURVE.q:
        raise ValueError("scalar must be in the range [0, q)")
    return i


class Schnorr(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        self.sessions: dict[int, Session] = {}

    @slash_command(name="schnorr", description="Schnorr proof of knowledge of a discrete logarithm (P-384).")
    async def schnorr(self, interaction: Interaction):
        pass

    @schnorr.subcommand(description="Check whether a transcript (u, c, z) is accepted by the interactive verifier.")
    async def transcript(self, interaction: Interaction,
                         pubkey: str = SlashOption(description="The public key h (hex SEC1 point)."),
                         u: str = SlashOption(description="The commitment u (hex SEC1 point)."),
                         c: str = SlashOption(description="The challenge c (hex integer)."),
                         z: str = SlashOption(description="The response z (hex integer).")):
        try:
            h = parse_point(pubkey)
            u = parse_point(u)
        except ValueError as e:
            await interaction.send(f"Invalid point: {e}.", ephemeral=True)
            return

        try:
            c = parse_scalar(c)
            z = parse_scalar(z)
        except ValueError as e:
            await interaction.send(f"Invalid scalar: {e}.", ephemeral=True)
            return

        if verify_interactive(h, u, c, z):
            await interaction.send("Transcript accepted.", ephemeral=True)
        else:
            await interaction.send("Transcript rejected.", ephemeral=True)

    @schnorr.subcommand(description="Start an interactive proof by sending your commitment.")
    async def commit(self, interaction: Interaction,
                     pubkey: str = SlashOption(description="Your public key h (hex SEC1 point)."),
                     u: str = SlashOption(description="Your commitment u (hex SEC1 point).")):
        try:
            h = parse_point(pubkey)
            u = parse_point(u)
        except ValueError as e:
            await interaction.send(f"Invalid point: {e}.", ephemeral=True)
            return

        c = secrets.randbelow(CURVE.q)
        self.sessions[interaction.user.id] = Session(h, u, c)

        await interaction.send(f"Challenge c:\n```{c:x}```\nAnswer with `/schnorr respond`.", ephemeral=True)

    @schnorr.subcommand(description="Finish the interactive proof by sending your response to the challenge.")
    async def respond(self, interaction: Interaction,
                      z: str = SlashOption(description="Your response z (hex integer).")):
        session = self.sessions.get(interaction.user.id)
        if session is None:
            await interaction.send("No active session. Start one with `/schnorr commit`.", ephemeral=True)
            return

        try:
            z = parse_scalar(z)
        except ValueError as e:
            await interaction.send(f"Invalid scalar: {e}.", ephemeral=True)
            return

        del self.sessions[interaction.user.id]

        if verify_interactive(session.h, session.u, session.c, z):
            await interaction.send("Proof accepted.", ephemeral=True)
        else:
            await interaction.send("Proof rejected. Send a new commitment to try again.", ephemeral=True)
