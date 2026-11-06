"""Keep the suite off the real GCS documents.

``DocumentStore`` reads and writes the bucket named in the environment. A test that
calls ``get``, ``set``, ``patch``, or ``update`` without stubbing that instance fails here
instead of changing the bucket. Stubbing the instance method still wins over these class methods.
``JSONStore`` is left alone; tests that use it already replace the instance.
"""

import os

# Settings refuse to load without these; tests never sign or decrypt real tokens.
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-unit-tests-only-0000")
os.environ.setdefault("ENCRYPTION_KEY", "test-encryption-key-for-unit-tests-0000")

import pytest  # noqa: E402

from models.json_store import DocumentStore  # noqa: E402


def _refuse(method: str):
    def blocked(self, *args, **kwargs):
        raise AssertionError(
            f"Test called DocumentStore.{method} on {self.blob_name} without a stub"
        )

    return blocked


@pytest.fixture(autouse=True)
def block_real_document_store(monkeypatch):
    monkeypatch.setattr(DocumentStore, "get", _refuse("get"))
    monkeypatch.setattr(DocumentStore, "set", _refuse("set"))
    monkeypatch.setattr(DocumentStore, "patch", _refuse("patch"))
    monkeypatch.setattr(DocumentStore, "update", _refuse("update"))


@pytest.fixture(autouse=True)
def reset_rate_limits():
    from services import rate_limit

    rate_limit.limiter.reset()
    yield
    rate_limit.limiter.reset()
