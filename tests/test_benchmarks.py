from unittest.mock import Mock

import pytest

from benchmarks.benchmark_dilithium import profile_dilithium
from benchmarks.benchmark_ml_dsa import profile_ml_dsa


@pytest.mark.parametrize(
    "profile, expected_calls",
    [(profile_dilithium, (101, 101, 101)), (profile_ml_dsa, (501, 1, 1))],
)
def test_profile_operations(profile, expected_calls):
    scheme = Mock()
    scheme.keygen.return_value = (b"pk", b"sk")
    scheme.sign.return_value = b"sig"
    scheme.verify.return_value = True

    profile(scheme)

    # Each helper runs one keygen, sign and verify before profiling.
    operations = (scheme.keygen, scheme.sign, scheme.verify)
    assert tuple(op.call_count for op in operations) == expected_calls
