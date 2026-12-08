"""Test-suite network policy fixture (v14, PR-2).

The suite runs local lab servers on 127.0.0.1. The production
transport default (aegisops.netpolicy.DEFAULT_POLICY) blocks loopback;
tests therefore install the explicit authorized-lab policy for the
duration of each test and restore the previous policy afterwards.
This is the documented lab-flag path — production code never enables
it silently. Tests that verify the default policy (test_v14_netpolicy)
override it explicitly with tools.netpolicy_context(...).
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import netpolicy, tools


@pytest.fixture(autouse=True)
def _lab_netpolicy():
    previous = tools.set_netpolicy(
        netpolicy.NetPolicy(allow_loopback_lab=True))
    try:
        yield
    finally:
        tools.set_netpolicy(previous)
