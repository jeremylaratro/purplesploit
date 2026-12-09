"""Regression coverage for the canonical secret-name boundary."""

import pytest

from purplesploit.core.framework import Framework
from purplesploit.core.secrets import SecretRedactor, is_secret_key


@pytest.mark.parametrize("name", [
    "AESKEY", "aes_key", "NTHASH", "nt_hash", "COOKIE", "COOKIES",
])
def test_canonical_classifier_covers_module_credential_secret_aliases(name):
    assert is_secret_key(name)
    assert Framework._is_sensitive_name(name)


def test_secret_redactor_covers_structured_and_textual_aliases():
    sentinel = "S3ntinel-secret-value"
    redactor = SecretRedactor(replacement="[redacted]")
    value = redactor.redact({
        "AESKEY": sentinel,
        "COOKIES": sentinel,
        "message": f"NTHASH={sentinel} aes_key: {sentinel} cookies={sentinel}",
    })

    assert value["AESKEY"] == "[redacted]"
    assert value["COOKIES"] == "[redacted]"
    assert sentinel not in value["message"]
