"""Minimal smoke tests to verify the Python 3.13 environment and package layout."""

import sys

import services


def test_python_version_is_3_13_or_higher() -> None:
    """Ensure the runtime meets the Python 3.13+ requirement."""
    assert sys.version_info >= (3, 13)


def test_services_package_imports() -> None:
    """Ensure the top-level services package is importable."""
    assert services.__doc__ is not None
