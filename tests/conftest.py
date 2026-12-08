from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "unit"))
os.environ.setdefault("UNIAUDIT_LIBRARY", str(ROOT / "library"))


@pytest.fixture(scope="session")
def library():
    from uniaudit_engine.library import load_library

    return load_library(ROOT / "library")
