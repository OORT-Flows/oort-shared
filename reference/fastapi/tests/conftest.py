from __future__ import annotations

import pytest

from adapter import ReferenceBff


@pytest.fixture
def ref() -> ReferenceBff:
    return ReferenceBff()
