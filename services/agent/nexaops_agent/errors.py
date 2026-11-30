"""Errors raised by operational modules."""


class UserError(Exception):
    """Input rejected by the operation; the message is shown to the NexaOps user (HTTP 400)."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message
