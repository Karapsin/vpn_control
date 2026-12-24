"""A synthetic Android row for aggregation and equivalence tests with no runnable procedure."""
from unittest import mock

from agent_tools import native_acceptance_matrix as matrix


REQUIREMENT = "fixture-native-cli"


def install(test):
    requirements = matrix.load_requirements()
    fixture = dict(requirements["android-api29-native-cli"], requirementId=REQUIREMENT)
    replacement = mock.patch.object(matrix, "load_requirements", return_value={**requirements, REQUIREMENT: fixture})
    replacement.start()
    test.addCleanup(replacement.stop)
