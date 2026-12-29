import hashlib
import json
import os
import time
import urllib.request

import pytest
from jsonschema import Draft4Validator

SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
    "a560296ca8c921f3bdb8d4a8db57ab83dae968a7/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
ATTEMPTS = 5
PAUSE = 4
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def fetch_schema() -> bytes:
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(SCHEMA_URL, timeout=30) as response:
                return bytes(response.read())
        except OSError:
            if attempt == ATTEMPTS - 1:
                raise
            time.sleep(PAUSE * (attempt + 1))
    raise AssertionError


@pytest.fixture(scope="session")
def sarif_schema() -> Draft4Validator:
    try:
        raw = fetch_schema()
    except OSError as error:
        if os.environ.get("CI"):
            raise
        pytest.skip(f"the official SARIF schema cannot be fetched: {error}")
    assert hashlib.sha256(raw).hexdigest() == SCHEMA_SHA256
    return Draft4Validator(json.loads(raw))
