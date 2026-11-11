"""Check the native fixture's report checks without invoking a compiler."""
import contextlib
import io
import json
import unittest
from unittest import mock

import validate_recompile as validation


class RecompileReportingTests(unittest.TestCase):
    def setUp(self):
        self.change = {
            'case': 'nested-function-name-change', 'module': '/$bunfs/root/claude',
            'before': 'collision', 'after': 'collision7',
            'effect': 'function name and stack text can change',
        }

    def run_with_reports(self, reports):
        def fixture(runtime):
            for report in reports:
                print(json.dumps(report))
            return self.change
        output = io.StringIO()
        with mock.patch.object(validation, '_check_recompile_options', side_effect=fixture), \
                contextlib.redirect_stdout(output):
            validation.check_recompile_options(b'unexecuted fixture')
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_observed_rename_and_other_results_are_emitted(self):
        reports = [{'case': 'runtime-environment-reads', 'matched': True}, self.change]
        self.assertEqual(self.run_with_reports(reports), reports)

    def test_removing_the_rename_report_is_detected(self):
        with self.assertRaisesRegex(AssertionError, 'missing or incorrect nested-name report'):
            self.run_with_reports([{'case': 'runtime-environment-reads', 'matched': True}])

    def test_incorrect_rename_details_are_detected(self):
        with self.assertRaisesRegex(AssertionError, 'missing or incorrect nested-name report'):
            self.run_with_reports([dict(self.change, after='wrong')])

    def test_duplicate_rename_reports_are_detected(self):
        with self.assertRaisesRegex(AssertionError, 'missing or incorrect nested-name report'):
            self.run_with_reports([self.change, self.change])


if __name__ == '__main__':
    unittest.main()
