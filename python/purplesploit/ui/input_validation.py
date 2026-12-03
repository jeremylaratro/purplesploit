"""Small console input checks; execution validation remains with the engine."""
import ipaddress
import re
from urllib.parse import urlsplit


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def is_hostname(value):
    return bool(value and len(value) <= 253 and all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in value.rstrip('.').split('.')))


def valid_target(value):
    if not value or any(c.isspace() for c in value):
        return False
    if '://' in value:
        try:
            url = urlsplit(value)
            return (url.scheme in {'http', 'https'} and url.port != 0
                    and not url.username and not url.password
                    and (is_ip(url.hostname) or is_hostname(url.hostname)))
        except ValueError:
            return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        # A malformed numeric IP should not become a hostname.
        return not re.fullmatch(r"[\d.]+", value) and is_hostname(value)


def valid_credential(username, password):
    return bool(username and username.strip() == username
                and not any(c.isspace() or ord(c) < 32 for c in username)
                and password)
