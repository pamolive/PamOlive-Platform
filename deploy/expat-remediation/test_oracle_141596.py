"""Pure checks for the bounded, test-only CVE-2026-141596 C witness."""

import ast
import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PATCH = HERE / "CVE-2026-141596.patch"
ORACLE = HERE / "expat_141596_oracle.c"
LITERAL = r'"(?:\\.|[^"\\])*"'


def joined_literals(expression):
    return "".join(ast.literal_eval(part) for part in re.findall(LITERAL, expression))


def upstream_case(case):
    patch = re.sub(r"(?m)^\+", "", PATCH.read_text(encoding="utf-8"))
    start = patch.index("START_TEST(test_misc_cdata_entity_suspend_" + case + ")")
    return patch[start:patch.index("END_TEST", start)]


def upstream_document(case):
    block = upstream_case(case)
    match = re.search(r"const char \*const doc\s*=\s*((?:" + LITERAL
                      + r"\s*)+);", block)
    if not match:
        raise ValueError("missing upstream document: " + case)
    return joined_literals(match.group(1))


def oracle_document(case):
    source = ORACLE.read_text(encoding="utf-8")
    match = re.search(r"static const char " + case + r"\[\]\s*=\s*((?:"
                      + LITERAL + r"\s*)+);", source)
    if not match:
        raise ValueError("missing oracle document: " + case)
    return joined_literals(match.group(1))


class Oracle141596Tests(unittest.TestCase):
    def test_both_fixture_bytes_match_exact_upstream_cases(self):
        expected = {
            "wellformed": "<!DOCTYPE doc [\n"
                          "  <!ENTITY ge 'a<![CDATA[bZ]]>c<![CDATA[d]]>e<![CDATA[fZ]]>g'>\n"
                          "]>\n<doc>&ge;</doc>\n",
            "malformed": "<!DOCTYPE doc [\n"
                         "  <!ENTITY ge 'a<![CDATA[bZ'>\n"
                         "]>\n<doc>&ge;</doc>\n",
        }
        for case, document in expected.items():
            with self.subTest(case=case):
                self.assertEqual(upstream_document(case), document)
                self.assertEqual(oracle_document(case), document)
                self.assertLessEqual(len(document.encode("ascii")), 256)

    def test_upstream_xml_ge_branch_has_the_enforced_outcomes(self):
        for case, expected in (("wellformed", "abZcdefZg"),
                               ("malformed", "abZ")):
            with self.subTest(case=case):
                block = upstream_case(case)
                branch = block.split("#if XML_GE == 1", 1)[1].split("#else", 1)[0]
                self.assertIn('expectedAscii = "' + expected + '"', branch)
                self.assertIn('expectedAscii = "&ge;"', block)
                self.assertIn("XML_ResumeParser(parser)", block)
        self.assertIn("XML_ERROR_UNCLOSED_CDATA_SECTION",
                      upstream_case("malformed"))

    def test_success_line_is_machine_readable_and_complete(self):
        source = ORACLE.read_text(encoding="utf-8")
        match = re.search(r"printf\(\s*(" + LITERAL + r")\s*,\s*library\s*\);", source)
        self.assertIsNotNone(match)
        line = ast.literal_eval(match.group(1)) % "/usr/lib/libexpat.so.1"
        self.assertEqual(line.count("\n"), 1)
        self.assertTrue(line.endswith("\n"))
        self.assertEqual(json.loads(line), {
            "wellformed": {"status": "ok", "error": "none", "text": "abZcdefZg"},
            "malformed": {"status": "error", "error": "unclosed_cdata_section",
                          "text": "abZ"},
            "library": "/usr/lib/libexpat.so.1",
        })

    def test_statuses_text_and_xml_ge_are_enforced_by_c_witness(self):
        source = ORACLE.read_text(encoding="utf-8")
        for case, text, status, error in (
            ("wellformed", "abZcdefZg", "XML_STATUS_OK", "XML_ERROR_NONE"),
            ("malformed", "abZ", "XML_STATUS_ERROR",
             "XML_ERROR_UNCLOSED_CDATA_SECTION"),
        ):
            with self.subTest(case=case):
                self.assertRegex(source, r'run_case\("' + case + r'",\s*' + case
                                 + r',\s*sizeof\(' + case + r'\) - 1,\s*"' + text
                                 + r'",\s*' + status + r',\s*' + error + r'\)')
        self.assertIn("#if !defined(XML_GE) || XML_GE != 1", source)
        self.assertIn("#include <expat_config.h>", source)
        self.assertIn("XML_ResumeParser(seen.parser)", source)
        self.assertIn("XML_StopParser(seen->parser, XML_TRUE)", source)
        self.assertIn("const XML_Char *characters", source)
        self.assertIn("(unsigned int)characters[i]", source)
        self.assertIn("MAX_CALLBACK_TEXT = 64, MAX_RESUMES = 64", source)
        self.assertIn("setrlimit(RLIMIT_CPU, &cpu)", source)
        self.assertIn("setrlimit(RLIMIT_AS, &memory)", source)
        self.assertIn('dlsym(RTLD_DEFAULT, "XML_Parse")', source)
        self.assertIn("dladdr(symbol, &info)", source)


if __name__ == "__main__":
    unittest.main()
