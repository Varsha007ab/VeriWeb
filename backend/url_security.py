
import ipaddress
import socket
from urllib.parse import urlsplit


class UnsafeURLError(ValueError):
    pass


def validate_public_url(url: str) -> str:
    """Basic URL and DNS validation for public web destinations."""

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname

        if parsed.scheme not in ("http", "https"):
            raise UnsafeURLError("Only HTTP and HTTPS URLs are allowed.")

        if not hostname:
            raise UnsafeURLError("A valid hostname is required.")

        if parsed.username is not None or parsed.password is not None:
            raise UnsafeURLError("URLs containing credentials are not allowed.")

        if parsed.port not in (None, 80, 443):
            raise UnsafeURLError("Only standard HTTP/HTTPS ports are allowed.")

        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )

        if not addresses:
            raise UnsafeURLError("The hostname could not be resolved.")

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                raise UnsafeURLError(
                    "Private, local, or reserved network destinations are not allowed."
                )

        return url

    except (ValueError, socket.gaierror, OSError) as exc:
        if isinstance(exc, UnsafeURLError):
            raise

        raise UnsafeURLError(
            "The URL could not be validated."
        ) from exc
