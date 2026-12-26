# Copyright (c) 2026 Nelaric Contributors
"""Regression tests for the header documentation check."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from check_header_docs import Header, changed_source_findings, xml_findings
from check_public_docs import undocumented_first_public_methods
from header_doc_rules import is_project_header

HEADER = "ProtoLens/src/Lookup.h"
FILE_DOC = """/** @file Lookup.h
 * @brief Declares lookup interfaces for the test module.
 */
#pragma once
"""


class HeaderGateTests(unittest.TestCase):
    def test_implicit_public_methods_in_structs(self):
        source = """struct Context
{
    int limit = std::numeric_limits<int>::max();
    void Log();
private:
    void Write();
};
"""
        self.assertEqual(undocumented_first_public_methods(source), [(4, "Log")])
        documented = source.replace("    void Log", "    /// Log one message.\n    void Log")
        self.assertEqual(undocumented_first_public_methods(documented), [])

    def test_variadic_template_preserves_method_documentation(self):
        source = """class Plan {
public:
    template <class TTask, class... TArgs>
    Handle Emplace(TArgs&&... args);
};
"""
        self.assertEqual(undocumented_first_public_methods(source), [(4, "Emplace")])
        documented = source.replace("    template", "    /// Add one task.\n    template")
        self.assertEqual(undocumented_first_public_methods(documented), [])

    def test_new_header_requires_file_and_brief(self):
        source = "#pragma once\n"
        findings = changed_source_findings(Header(HEADER, None, "", source))
        self.assertEqual([item.rule for item in findings], ["DOC_FILE", "DOC_FILE_BRIEF"])
        self.assertEqual(changed_source_findings(Header(HEADER, None, "", FILE_DOC)), [])

    def test_legacy_findings_follow_unchanged_lines(self):
        before = "#pragma once\n//! Legacy comment.\nstruct Lookup;\n"
        self.assertEqual(changed_source_findings(Header(HEADER, HEADER, before, "\n" + before)), [])
        after = before.replace("Legacy comment.", "Updated comment.")
        self.assertEqual(
            [item.rule for item in changed_source_findings(Header(HEADER, HEADER, before, after))], ["DOC_FORMAT"]
        )

    def test_changed_comment_rechecks_empty_fields(self):
        before = FILE_DOC + "/** @brief Finds an item.\n * @param[in] Id\n */\nvoid Find(int Id);\n"
        after = before.replace(" * @param[in] Id\n", " * @param[in] Id\n * @note The lookup is local.\n")
        self.assertEqual(changed_source_findings(Header(HEADER, HEADER, before, before)), [])
        findings = changed_source_findings(Header(HEADER, HEADER, before, after))
        self.assertEqual([item.message for item in findings], ["Fill in @param Id"])

    def test_literal_markers_are_ignored(self):
        header = (
            FILE_DOC
            + """
constexpr const char* Example = R"cpp(//! Text in an example.
/** A block of example text. */
)cpp";
constexpr const char* Other = "///< Example";
"""
        )
        self.assertEqual(changed_source_findings(Header(HEADER, None, "", header)), [])

    def test_project_headers_exclude_dependencies_and_generated_files(self):
        self.assertTrue(is_project_header("ProtoLens/src/app/cli/Lookup.cppm"))
        self.assertTrue(is_project_header("ProtoLens/tests/process/src/Process.cppm"))
        self.assertFalse(is_project_header("src/app/cli/Lookup.cppm"))
        self.assertFalse(is_project_header("tests/Lookup.hxx"))
        self.assertFalse(is_project_header("ProtoLens/src/app/cli/Lookup.cpp"))
        self.assertFalse(is_project_header("ProtoLens/src/ThirdParty/clang/Index.h"))
        self.assertFalse(is_project_header("ProtoLens/.mcpp/Dependency.cppm"))
        self.assertFalse(is_project_header("ProtoLens/target/generated.cppm"))
        self.assertFalse(is_project_header("ProtoLens/src/../Lookup.h"))

    def test_xml_reports_fields_for_the_documented_signature(self):
        xml = f"""<doxygen>
  <compounddef kind="file">
    <sectiondef>
      <memberdef kind="function">
        <type>int</type><name>Find</name><argsstring>(int Key)</argsstring>
        <templateparamlist><param><type>typename Value</type></param></templateparamlist>
        <param><type>int</type><declname>Key</declname></param>
        <briefdescription><para>Finds a value.</para></briefdescription>
        <detaileddescription><para><parameterlist kind="param"><parameteritem>
          <parameternamelist><parametername>Id</parametername></parameternamelist>
          <parameterdescription><para>The lookup ID.</para></parameterdescription>
        </parameteritem></parameterlist></para></detaileddescription>
        <location file="{HEADER}" line="6" />
      </memberdef>
    </sectiondef>
  </compounddef>
</doxygen>
"""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "header.xml").write_text(xml, encoding="utf-8")
            outcomes = xml_findings(root, {HEADER: FILE_DOC + "/// Finds a value.\nint Find(int Key);\n"})
        self.assertEqual(len(outcomes), 1)
        _, findings = next(iter(outcomes.values()))
        self.assertCountEqual(
            [item.message for item in findings],
            [
                "Find(int Key): Missing @param Key",
                "Find(int Key): @param Id is absent from the declaration",
                "Find(int Key): Missing @tparam Value",
                "Find(int Key): Missing @return or @retval",
            ],
        )


if __name__ == "__main__":
    unittest.main()
