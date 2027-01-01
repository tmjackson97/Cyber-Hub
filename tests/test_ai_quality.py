"""Checks for local AI output safety and source presentation."""
import json
import unittest
from ai_ui import markdown
from ai_service import constrain_citations, SYSTEM


class AnalysisQuality(unittest.TestCase):
    def test_unverified_patch_link_is_removed(self):
        evidence=json.dumps({'source_evidence':[{'url':'https://vendor.example/advisory'}]})
        answer=constrain_citations('Patch https://invented.example/fix; see https://vendor.example/advisory',evidence)
        self.assertNotIn('https://invented.example',answer)
        self.assertIn('https://vendor.example/advisory',answer)

    def test_missing_evidence_instruction(self):
        self.assertIn('Not established by available sources',SYSTEM)
        self.assertIn('exploitation',SYSTEM)
        self.assertIn('Cite every factual version',SYSTEM)

    def test_markdown_is_rendered_and_safe(self):
        rendered=markdown('### Analysis\n- **Fixed** in `2.0.2` [Vendor](https://vendor.example/advisory)\n\n| Fact | Source |\n|---|---|\n| Fix | Vendor |\n<script>alert(1)</script> [bad](javascript:alert(1))')
        for tag in ('<h5>','<ul>','<strong>','<code>','<table>'):
            self.assertIn(tag,rendered)
        self.assertNotIn('<script>',rendered)
        self.assertNotIn('href="javascript:',rendered)


if __name__=='__main__':unittest.main()
