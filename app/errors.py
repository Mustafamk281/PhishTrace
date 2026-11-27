"""Stable error codes and safe error responses.

Every error that reaches the client has the shape
    {"error": {"code": "E_SOMETHING", "message": "human readable", "ref": "optional id"}}
Stack traces are never returned; unexpected errors get a reference id that is written
to the audit log so an administrator can correlate it.
"""
from __future__ import annotations


class AppError(Exception):
    status = 400
    code = "E_BAD_REQUEST"
    message = "The request could not be processed."

    def __init__(self, message: str | None = None, *, code: str | None = None, status: int | None = None):
        super().__init__(message or self.message)
        if message:
            self.message = message
        if code:
            self.code = code
        if status:
            self.status = status

    def to_dict(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


class AuthRequired(AppError):
    status, code, message = 401, "E_AUTH_REQUIRED", "Please sign in."


class AuthInvalid(AppError):
    # Same message for wrong password, unknown user and locked account (no user enumeration).
    status, code, message = 401, "E_AUTH_INVALID", "Invalid username or password."


class Forbidden(AppError):
    # Deliberately generic: never says whether the record exists.
    status, code, message = 403, "E_FORBIDDEN", "Access denied."


class CsrfFailed(AppError):
    status, code, message = 403, "E_CSRF", "Security token missing or invalid. Reload the page and try again."


class NotFound(AppError):
    status, code, message = 404, "E_NOT_FOUND", "Not found."


class Conflict(AppError):
    status, code, message = 409, "E_CONFLICT", "Conflicting request."


class RateLimited(AppError):
    status, code, message = 429, "E_RATE_LIMITED", "Too many requests. Please wait and try again."


class FileTypeError(AppError):
    status, code, message = 415, "E_FILE_TYPE", "Only .eml files are accepted."


class FileTooLarge(AppError):
    status, code, message = 413, "E_FILE_TOO_LARGE", "File exceeds the maximum allowed size."


class FileEmpty(AppError):
    status, code, message = 400, "E_FILE_EMPTY", "The uploaded file is empty."


class EmlStructureError(AppError):
    status, code, message = 422, "E_EML_STRUCTURE", "The file is not a valid email message."


class ValidationFailed(AppError):
    status, code, message = 422, "E_VALIDATION", "Invalid input."


class ConfirmationRequired(AppError):
    status, code, message = 400, "E_CONFIRM_REQUIRED", "This action requires explicit confirmation."


ERROR_CATALOGUE = {
    cls.code: (cls.status, cls.message)
    for cls in (AuthRequired, AuthInvalid, Forbidden, CsrfFailed, NotFound, Conflict, RateLimited,
                FileTypeError, FileTooLarge, FileEmpty, EmlStructureError, ValidationFailed,
                ConfirmationRequired)
}
ERROR_CATALOGUE["E_INTERNAL"] = (500, "An internal error occurred.")
