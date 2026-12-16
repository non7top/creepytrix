#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for the vul_dev RSS parser and the data-driven module check."""

import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))
import update_vuln_registry as upd  # noqa: E402

from modules.local_scan import BitrixLocalScanner  # noqa: E402

_RSS = b'''<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>
<item><title>Universal Import</title><code>acrit.import</code>
<version>\xd0\xb4\xd0\xbe 1.79.0</version><pubDate>29.06.2026</pubDate>
<src_link>s</src_link><fix_link>f</fix_link></item>
<item><title>No version here</title><code>foo.bar</code><version>latest</version></item>
</channel></rss>'''


class _NullLog:
    def __getattr__(self, _):
        return lambda *a, **k: None


class TestParser(unittest.TestCase):
    def test_parses_version_and_skips_unparseable(self):
        mods = upd.parse(_RSS)
        self.assertEqual(len(mods), 1)  # foo.bar has no dotted version -> skipped
        self.assertEqual(mods[0]['code'], 'acrit.import')
        self.assertEqual(mods[0]['fixed'], '1.79.0')
        self.assertEqual(mods[0]['version_raw'], 'до 1.79.0')

    def test_sanitizes_polluted_rss_code(self):
        # Observed in the wild: <code> carrying a URL query + fragment.
        rss = (b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
               b'<item><title>Komtet</title>'
               b'<code>komtet.delivery?update_sys=Y#tab-about-link</code>'
               b'<version>\xd0\xb4\xd0\xbe 2.8.1</version>'
               b'<src_link>https://marketplace.1c-bitrix.ru/solutions/komtet.delivery/?x=1</src_link>'
               b'</item></channel></rss>')
        mods = upd.parse(rss)
        self.assertEqual(len(mods), 1)
        self.assertEqual(mods[0]['code'], 'komtet.delivery')  # query/fragment stripped
        self.assertEqual(mods[0]['fixed'], '2.8.1')

    def test_empty_and_malformed_xml_returns_empty(self):
        self.assertEqual(upd.parse(b''), [])
        self.assertEqual(upd.parse(None), [])
        self.assertEqual(upd.parse(b'<not-xml>'), [])


class TestModuleCheck(unittest.TestCase):
    def _root_with_module(self, code, version):
        d = tempfile.mkdtemp()
        moddir = os.path.join(d, 'bitrix', 'modules', code, 'install')
        os.makedirs(moddir)
        with open(os.path.join(moddir, 'version.php'), 'w') as f:
            f.write(f'<?\n$arModuleVersion=array("VERSION"=>"{version}");\n')
        # minimal bitrix marker so find_web_root succeeds
        os.makedirs(os.path.join(d, 'bitrix', 'modules', 'main'))
        return d

    def test_flags_outdated_module(self):
        # acrit.import fixed 1.79.0 -> installed 1.78.0 is vulnerable
        root = self._root_with_module('acrit.import', '1.78.0')
        res = BitrixLocalScanner(_NullLog(), web_root=root).scan()
        mods = [f for f in res.findings if f.category == 'module']
        self.assertTrue(any('acrit.import' in f.title for f in mods))

    def test_patched_module_not_flagged(self):
        root = self._root_with_module('acrit.import', '1.79.0')
        res = BitrixLocalScanner(_NullLog(), web_root=root).scan()
        self.assertFalse([f for f in res.findings if f.category == 'module'])

    def test_flags_withdrawn_module_at_any_version(self):
        # aspro.priority is 'снято с публикации' (withdrawn) -> flagged critical
        # regardless of installed version; remediation is removal, not update.
        root = self._root_with_module('aspro.priority', '99.99.99')
        res = BitrixLocalScanner(_NullLog(), web_root=root).scan()
        mods = [f for f in res.findings if f.category == 'module']
        self.assertTrue(any('aspro.priority' in f.title and f.severity == 'critical'
                            for f in mods))


_GRID = '''
<tr class="main-grid-row main-grid-row-body" data-id="1">
<td data-column-id="vul_module"><div class="main-grid-cell-inner"><a href="https://marketplace.1c-bitrix.ru/solutions/acme.mod/">Acme: Mod</a></div></td>
<td data-column-id="vul_issue_version"><div class="main-grid-cell-inner">до 1.2.3</div></td>
<td data-column-id="vul_date_publication2"><div class="main-grid-cell-inner">01.02.2025</div></td>
</tr>
<tr class="main-grid-row main-grid-row-body" data-id="2">
<td data-column-id="vul_module"><div class="main-grid-cell-inner"><span>Аспро: Приорити</span></div></td>
<td data-column-id="vul_issue_version"><div class="main-grid-cell-inner">снято с публикации</div></td>
</tr>
'''


class TestParseHtml(unittest.TestCase):
    def test_splits_matched_and_unmatched(self):
        matched, unmatched = upd.parse_html(_GRID)
        self.assertEqual([m['code'] for m in matched], ['acme.mod'])
        self.assertEqual(matched[0]['fixed'], '1.2.3')
        self.assertEqual(len(unmatched), 1)
        self.assertEqual(unmatched[0]['name'], 'Аспро: Приорити')
        self.assertIsNone(unmatched[0]['code'])          # no marketplace link
        self.assertIn('снято', unmatched[0]['status'])


class TestReportUnmatched(unittest.TestCase):
    def test_covered_row_is_not_a_gap(self):
        _matched, unmatched = upd.parse_html(_GRID)
        manual = [{'code': 'aspro.priority', 'name': 'Аспро: Приорити'}]
        self.assertEqual(upd.report_unmatched(unmatched, manual), [])

    def test_uncovered_row_is_a_gap(self):
        _matched, unmatched = upd.parse_html(_GRID)
        gaps = upd.report_unmatched(unmatched, manual_mods=[])
        self.assertEqual([g['name'] for g in gaps], ['Аспро: Приорити'])


class TestVersioning(unittest.TestCase):
    def test_next_version_starts_at_one(self):
        self.assertEqual(upd.next_version({}), 1)
        self.assertEqual(upd.next_version({'version': 4}), 5)
        self.assertEqual(upd.next_version({'version': 'bad'}), 1)

    def test_modules_changed_ignores_cosmetic_fields(self):
        old = [{'code': 'a.b', 'fixed': '1.0.0', 'name': 'Old name', 'published': '01.01.2025'}]
        new = [{'code': 'a.b', 'fixed': '1.0.0', 'name': 'New name', 'published': '09.09.2025'}]
        self.assertFalse(upd.modules_changed(old, new))  # only name/date differ

    def test_modules_changed_detects_new_fixed_and_withdrawn(self):
        base = [{'code': 'a.b', 'fixed': '1.0.0'}]
        self.assertTrue(upd.modules_changed(base, [{'code': 'a.b', 'fixed': '1.1.0'}]))
        self.assertTrue(upd.modules_changed(base, [{'code': 'a.b', 'fixed': None, 'withdrawn': True}]))
        self.assertTrue(upd.modules_changed(base, base + [{'code': 'c.d', 'fixed': '2.0.0'}]))


class TestReduceLatest(unittest.TestCase):
    def test_withdrawn_supersedes_versioned(self):
        rows = [
            {'code': 'x.y', 'fixed': '1.0.0'},
            {'code': 'x.y', 'fixed': None, 'withdrawn': True},
        ]
        out = upd.reduce_latest(rows)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].get('withdrawn'))

    def test_keeps_highest_fixed(self):
        rows = [
            {'code': 'a.b', 'fixed': '1.2.0'},
            {'code': 'a.b', 'fixed': '1.10.0'},
        ]
        out = upd.reduce_latest(rows)
        self.assertEqual(out[0]['fixed'], '1.10.0')

    def test_drops_malformed_codes(self):
        # Garbage guard: only clean [a-z0-9._]+ codes survive.
        rows = [
            {'code': 'ok.mod', 'fixed': '1.0.0'},
            {'code': 'komtet.delivery?update_sys=Y#tab-about-link', 'fixed': '2.8.1'},
            {'code': 'UPPER.case', 'fixed': '1.0.0'},
            {'code': '', 'fixed': '1.0.0'},
        ]
        out = upd.reduce_latest(rows)
        self.assertEqual([m['code'] for m in out], ['ok.mod'])


class TestMainFallback(unittest.TestCase):
    @patch('update_vuln_registry.write_registry')
    @patch('update_vuln_registry.collect_pages')
    @patch('update_vuln_registry.fetch')
    def test_main_falls_back_when_rss_404(self, mock_fetch, mock_collect, mock_write):
        mock_fetch.side_effect = urllib.error.HTTPError(
            'https://www.1c-bitrix.ru/vul_dev/rss/', 404, 'Not Found', {}, None)
        mock_collect.return_value = ([{'code': 'page.mod', 'fixed': '1.0.0'}], [])
        rc = upd.main(['update_vuln_registry.py'])
        self.assertEqual(rc, 0)
        self.assertTrue(mock_write.called)
        written_mods = mock_write.call_args[0][0]
        self.assertTrue(any(m['code'] == 'page.mod' for m in written_mods))

    @patch('update_vuln_registry.write_registry')
    @patch('update_vuln_registry.collect_pages')
    @patch('update_vuln_registry.fetch')
    def test_rss_404_emits_annotation_and_summary(self, mock_fetch, mock_collect, _mock_write):
        mock_fetch.side_effect = urllib.error.HTTPError(
            'https://www.1c-bitrix.ru/vul_dev/rss/', 404, 'Not Found', {}, None)
        mock_collect.return_value = ([{'code': 'page.mod', 'fixed': '1.0.0'}], [])
        with tempfile.TemporaryDirectory() as d:
            summary = os.path.join(d, 'summary.md')
            out = io.StringIO()
            with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': summary}), \
                    patch('sys.stdout', out), patch('sys.stderr', io.StringIO()):
                self.assertEqual(upd.main(['update_vuln_registry.py']), 0)
            with open(summary, encoding='utf-8') as f:
                summary_text = f.read()
        lines = [ln for ln in out.getvalue().splitlines()
                 if ln.startswith('::warning title=vul_dev RSS feed unavailable::')]
        self.assertEqual(len(lines), 1)
        self.assertIn('404', lines[0])
        self.assertIn('RSS feed unavailable', summary_text)

    @patch('update_vuln_registry.collect_pages')
    @patch('update_vuln_registry.fetch')
    def test_main_aborts_when_both_rss_and_pages_fail(self, mock_fetch, mock_collect):
        mock_fetch.side_effect = urllib.error.HTTPError(
            'https://www.1c-bitrix.ru/vul_dev/rss/', 404, 'Not Found', {}, None)
        mock_collect.side_effect = RuntimeError('Network down')
        with patch('update_vuln_registry.RSS_SNAPSHOT', '/nonexistent/path/rss.xml'):
            rc = upd.main(['update_vuln_registry.py'])
        self.assertEqual(rc, 1)


if __name__ == '__main__':
    unittest.main()
