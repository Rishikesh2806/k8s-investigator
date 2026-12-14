"""Env-style secret names (DB_PASSWORD, STRIPE_API_KEY) are redacted.

Found by the live tool-policy demo: `\\bpassword\\b` did not match DB_PASSWORD,
because `_` is a word character, and secret-named dict keys were not checked.
"""

import pytest

from app.redaction import redact_secrets, redact_structure


@pytest.mark.parametrize(
    "text, secret",
    [
        ("DB_PASSWORD=demo-password-not-real-7731", "demo-password-not-real-7731"),
        ("  STRIPE_API_KEY:  sk_live_abcdef123", "sk_live_abcdef123"),
        ("GITHUB_TOKEN=ghx_1234567", "ghx_1234567"),
        ("POSTGRES_PASSWORD: 'hunter2xyz'", "hunter2xyz"),
    ],
)
def test_env_style_secrets_are_redacted(text, secret):
    redacted, count = redact_secrets(text)
    assert secret not in redacted
    assert count >= 1


@pytest.mark.parametrize(
    "text",
    [
        "DB_PASSWORD:  <set to the key 'password' in secret 'db'>",  # useful evidence
        "secretKeyRef: db-creds",
        "max_tokens=4096",
        "Liveness probe failed: tokens: 12",
    ],
)
def test_non_secrets_are_kept(text):
    assert redact_secrets(text)[0] == text


def test_secret_named_keys_in_structured_results():
    result = redact_structure(
        {
            "status": "success",
            "data": {"DB_PASSWORD": "s3cr3t", "DB_USER": "payments", "api_token": "x1"},
            "tokens_used": 5,
        }
    )
    assert result["data"] == {
        "DB_PASSWORD": "[REDACTED_SECRET]",
        "DB_USER": "payments",
        "api_token": "[REDACTED_SECRET]",
    }
    assert result["tokens_used"] == 5
