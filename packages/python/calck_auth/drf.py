"""Django REST Framework & Django integration for CALCK v1."""

from .canonical import canonicalize_query
from .errors import CalckError
from .token import CalckToken


class CalckAuthentication:
    """
    Drop-in DRF BaseAuthentication-compatible authenticator.
    Subclass and implement `get_session(session_id)` to load CalckSession from Redis/DB.
    """

    keyword = "CALCK1"

    def authenticate_header(self, request):
        return self.keyword

    def get_session(self, session_id: str):
        raise NotImplementedError("Implement get_session(session_id) in your DRF backend")

    def authenticate(self, request):
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if not auth_header.startswith("CALCK1."):
            return None

        try:
            token = CalckToken.parse(auth_header)
            session = self.get_session(token.session_id)
            if session is None:
                return None

            ts = int(request.META.get("HTTP_X_CALCK_TS", "0"))
            params = [(k, v) for k, vals in request.GET.lists() for v in vals]
            sorted_q = canonicalize_query(params)
            prev_hash_override = request.META.get("HTTP_X_CALCK_PREV_HASH")
            body_hash_header = request.META.get("HTTP_X_CALCK_BODY_HASH")
            session.verify_request(
                token,
                ts,
                request.method,
                request.path,
                sorted_q,
                request.body,
                prev_sig_hash_override=prev_hash_override,
                expected_body_hash=body_hash_header,
            )
            return (session, token)
        except CalckError as exc:
            from rest_framework.exceptions import AuthenticationFailed
            raise AuthenticationFailed(str(exc)) from exc
