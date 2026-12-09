"""The error that the verifier raises when a document fails a check. Port of `error.ts`."""

from __future__ import annotations

from typing import Literal, NoReturn

VerificationCategory = Literal["envelope", "encoding", "dcap", "tdx", "provenance", "policy"]


class VerificationError(Exception):
    """A document failed a check. `category` names the group of the check."""

    category: VerificationCategory

    def __init__(self, category: VerificationCategory, message: str) -> None:
        super().__init__(message)
        self.category = category

    @property
    def message(self) -> str:
        return str(self)


def fail(category: VerificationCategory, message: str) -> NoReturn:
    raise VerificationError(category, message)
