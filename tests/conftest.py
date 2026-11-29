"""Test setup. Every test runs against moto with dummy credentials, never against AWS.

The environment is replaced before boto3 is imported: dummy keys, no profile, and
config and credential file paths that do not exist, so nothing from ~/.aws can be
picked up. If boto3 still resolves anything other than the dummy key, or if the
mocked caller identity is not moto's fake account, the whole run stops.
"""

from __future__ import annotations

import os

for _var in (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
):
    os.environ.pop(_var, None)
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ["AWS_CONFIG_FILE"] = "/nonexistent/access-lifecycle-tests/config"
os.environ["AWS_SHARED_CREDENTIALS_FILE"] = "/nonexistent/access-lifecycle-tests/credentials"
os.environ["AWS_EC2_METADATA_DISABLED"] = "true"

import boto3  # noqa: E402
import pytest  # noqa: E402
from moto import mock_aws  # noqa: E402

from access_lifecycle import iam as iamx  # noqa: E402

MOTO_ACCOUNT = "123456789012"


def pytest_configure(config: pytest.Config) -> None:
    creds = boto3.Session().get_credentials()
    if creds is None or creds.access_key != "testing":
        pytest.exit("refusing to run: boto3 resolved credentials other than the dummy ones", 3)


@pytest.fixture(autouse=True)
def aws(monkeypatch: pytest.MonkeyPatch):
    """Start moto for every test, and stub the calls moto does not implement."""
    with mock_aws():
        identity = boto3.client("sts").get_caller_identity()
        if identity["Account"] != MOTO_ACCOUNT:
            pytest.exit("refusing to run: the caller identity is not moto's fake account", 3)
        # moto raises NotImplementedError for service specific credentials. The tests for
        # those calls replace these stubs with their own (see test_moto_gaps.py).
        monkeypatch.setattr(iamx, "list_service_specific_credentials", lambda iam, user: [])
        yield


@pytest.fixture
def iam():
    return boto3.client("iam")


@pytest.fixture
def sts():
    return boto3.client("sts")
