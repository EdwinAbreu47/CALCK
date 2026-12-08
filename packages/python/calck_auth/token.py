from dataclasses import dataclass
from .errors import InvalidTokenFormatError


@dataclass
class CalckToken:
    session_id: str
    epoch: int
    seq: int
    sig: str

    def to_compact_string(self) -> str:
        return f"CALCK1.{self.session_id}.{self.epoch}.{self.seq}.{self.sig}"

    @classmethod
    def parse(cls, raw: str) -> "CalckToken":
        parts = raw.strip().split(".")
        if len(parts) != 5 or parts[0] != "CALCK1":
            raise InvalidTokenFormatError("expected CALCK1.<session_id>.<epoch>.<seq>.<sig>")
        session_id, epoch_s, seq_s, sig = parts[1], parts[2], parts[3], parts[4]
        if not session_id or not sig:
            raise InvalidTokenFormatError("empty session_id or sig")
        try:
            epoch = int(epoch_s)
            seq = int(seq_s)
        except ValueError as exc:
            raise InvalidTokenFormatError("invalid epoch or seq") from exc
        return cls(session_id=session_id, epoch=epoch, seq=seq, sig=sig)
