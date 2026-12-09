class CalckError(Exception):
    def __init__(self, code: str, message: str = ""):
        self.code = code
        super().__init__(f"{code}: {message}" if message else code)


class InvalidTokenFormatError(CalckError):
    def __init__(self, msg: str = ""):
        super().__init__("INVALID_TOKEN_FORMAT", msg)


class InvalidSignatureError(CalckError):
    def __init__(self):
        super().__init__("INVALID_SIGNATURE")


class ReplayDetectedError(CalckError):
    def __init__(self, seq: int):
        super().__init__("REPLAY_DETECTED", f"seq {seq} already seen")


class OutOfWindowError(CalckError):
    def __init__(self, seq: int):
        super().__init__("OUT_OF_WINDOW", f"seq {seq} outside sliding window")


class EpochMismatchError(CalckError):
    def __init__(self, expected: int, got: int):
        super().__init__("EPOCH_MISMATCH", f"expected {expected}, got {got}")


class BodyHashMismatchError(CalckError):
    def __init__(self):
        super().__init__("BODY_HASH_MISMATCH")


class TimestampExpiredError(CalckError):
    def __init__(self):
        super().__init__("TIMESTAMP_EXPIRED")
