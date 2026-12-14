import copy
import json
import unittest
from pathlib import Path
from adpulse_dojo import convert, SEVERITIES

class ConverterTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((Path(__file__).resolve().parents[1] / 'examples/adpulse.json').read_text())
    def test_mapping(self):
        for source, target in SEVERITIES.items():
            self.report['findings'][0]['severity'] = source
            self.assertEqual(convert(self.report)['findings'][0]['severity'], target)
    def test_identity(self):
        before = convert(self.report)['findings'][0]
        self.report['findings'][0]['details'] = ['changed']
        after = convert(self.report)['findings'][0]
        self.assertEqual(before['unique_id_from_tool'], after['unique_id_from_tool'])
        self.assertNotEqual(before['description'], after['description'])
    def test_empty(self):
        self.report['findings'] = []
        self.assertEqual(convert(self.report), {'findings': []})
    def test_unknown(self):
        self.report['findings'][0]['severity'] = 'unknown'
        with self.assertRaises(ValueError): convert(self.report)
    def test_duplicate(self):
        self.report['findings'].append(copy.deepcopy(self.report['findings'][0]))
        with self.assertRaises(ValueError): convert(self.report)
    def test_invalid_root(self):
        with self.assertRaises(ValueError): convert([])
    def test_fields(self):
        finding = convert(self.report)['findings'][0]
        self.assertIn('example-object', finding['description'])
        self.assertEqual(finding['mitigation'], 'Review the policy.')
        self.assertIs(finding['verified'], False)
        self.assertNotIn('duplicate', finding)
