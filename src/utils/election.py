import base64
import secrets

from collections import Counter
from fastecdsa.curve import P384
from fastecdsa.point import Point
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type.univ import OctetString
from pyivxv.crypto import drbg
from pyivxv.crypto.ciphertext import ElGamalCiphertext
from pyivxv.crypto.decryption_proof import DecryptionProof, derive_seed
from pyivxv.crypto.keys import PrivateKey, PublicKey, generate_private_key
from pyivxv.crypto.zkp import generate_decryption_proof
from pyivxv.encoding.ec_point import point_to_bytes
from pyivxv.encoding.message import decode_from_point

SEC1_IDENTITY = b"\x00"

MAX_BALLOT_SIZE = 1024

INVALID_VOTE = "<invalid>"


class BallotError(ValueError):
    pass


def generate_keys(election_id: str) -> tuple[bytes, bytes]:
    sk = generate_private_key(election_id)
    pk = PublicKey(sk.public_key.H, election_id, lifted=False)
    return sk.private_bytes("PEM"), pk.public_bytes("PEM")


def load_keys(sk_pem: bytes, pk_pem: bytes) -> PrivateKey:
    pk = PublicKey.from_public_bytes(pk_pem)
    sk = PrivateKey.from_private_bytes(sk_pem, election_id(pk))
    if sk.public_key.H != pk.H:
        raise ValueError("the election private key does not match the public key")

    sk.public_key = pk
    return sk


def election_id(pk: PublicKey) -> str:
    return str(pk.election_id)


def parse_ballot(data: bytes) -> ElGamalCiphertext:
    try:
        ct = ElGamalCiphertext.from_bytes(data)
    except (PyAsn1Error, AssertionError, ValueError) as e:
        raise BallotError(f"unparseable: {e!r}")

    if ct.to_bytes() != data:
        raise BallotError("not canonical")

    if any(c >= P384.p for P in (ct.U, ct.V) for c in (P.x, P.y)):
        raise BallotError("coordinates not reduced modulo p")

    return ct


def _prove_identity(ct: ElGamalCiphertext, sk: PrivateKey) -> DecryptionProof:
    q = sk.curve.q
    t = secrets.randbelow(q - 1) + 1
    msg_commitment = ct.U * t
    key_commitment = sk.curve.G * t

    seed = derive_seed(sk.public_key.spki, ct.to_asn1(), SEC1_IDENTITY,
                       point_to_bytes(msg_commitment), point_to_bytes(key_commitment))
    challenge = drbg.randbelow(seed, q)

    return DecryptionProof(msg_commitment, key_commitment, (challenge * sk.x + t) % q)


def _decode_vote(M: Point) -> str:
    try:
        return decode_from_point(M, P384).decode("utf-8")
    except (RuntimeError, UnicodeDecodeError):
        return INVALID_VOTE


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decrypt_ballots(sk: PrivateKey, ballots: list[bytes]) -> tuple[dict, Counter[str]]:
    pk = sk.public_key
    packages = []
    tally: Counter[str] = Counter()

    for data in ballots:
        ct = parse_ballot(data)
        M = sk.decrypt(ct)

        if M.z == 0:
            proof = _prove_identity(ct, sk)
            message = SEC1_IDENTITY
            vote = INVALID_VOTE
        else:
            proof = generate_decryption_proof(M, ct, sk)
            message = point_to_bytes(M)
            vote = _decode_vote(M)

        packages.append({
            "ciphertext": _b64(data),
            "message": _b64(der_encoder.encode(OctetString(message))),
            "proof": _b64(proof.to_bytes()),
        })
        tally[vote] += 1

    secrets.SystemRandom().shuffle(packages)

    return {"election": election_id(pk), "proofs": packages}, tally
