import hashlib
import json
import os
import urllib.request

import pytest
from jsonschema import Draft4Validator

SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
    "a560296ca8c921f3bdb8d4a8db57ab83dae968a7/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


@pytest.fixture(scope="session")
def sarif_schema() -> Draft4Validator:
    try:
        with urllib.request.urlopen(SCHEMA_URL, timeout=30) as response:
            raw = response.read()
    except OSError as error:
        if os.environ.get("CI"):
            raise
        pytest.skip(f"the official SARIF schema cannot be fetched: {error}")
    assert hashlib.sha256(raw).hexdigest() == SCHEMA_SHA256
    return Draft4Validator(json.loads(raw))
