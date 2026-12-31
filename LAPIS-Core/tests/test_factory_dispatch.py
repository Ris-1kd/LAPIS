import tempfile
import unittest
from pathlib import Path

from lapis.ccec import _concrete_ccec_checks
from lapis.factory_dispatch import verify_configured_constructor_dispatch


class ConfiguredConstructorDispatchTests(unittest.TestCase):
    def _write(self, root: Path, relative: str, content: str) -> None:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def _dataset(self, root: Path) -> None:
        self._write(root, "pkg/datamodel/document.py", '''
class InputDocument:
    def __init__(self, path_or_stream, backend):
        self._init_doc(backend, path_or_stream)
    def _init_doc(self, backend, path_or_stream):
        self._backend = backend(self, path_or_stream=path_or_stream)

class ConversionInput:
    def docs(self, format_options, path_or_stream):
        format = InputFormat.METS_GBS
        options = format_options[format]
        backend = options.backend
        return InputDocument(path_or_stream=path_or_stream, backend=backend)
''')
        self._write(root, "pkg/backend/mets_backend.py", '''
class MetsBackend:
    def __init__(self, in_doc, path_or_stream):
        self._validate(path_or_stream)
    def _validate(self, xml_string):
        etree.fromstring(xml_string)
''')
        self._write(root, "pkg/document_converter.py", '''
from pkg.backend.mets_backend import MetsBackend
class FormatOption:
    def __init__(self, backend):
        self.backend = backend
def _get_default_option(format):
    options = {InputFormat.METS_GBS: FormatOption(backend=MetsBackend)}
    return options.get(format)
class DocumentConverter:
    def __init__(self, format):
        self.format_to_options = _get_default_option(format=format)
    def _convert(self, conv_input):
        return conv_input.docs(self.format_to_options)
''')

    def _edge(self):
        return {
            "boundary_callsite": {
                "file": "pkg/datamodel/document.py",
                "line": 6,
                "function": "_init_doc",
                "expr": "backend(self, path_or_stream=path_or_stream)",
            },
            "callsite": "backend(self, path_or_stream=path_or_stream)",
            "target": {
                "file": "pkg/backend/mets_backend.py",
                "line": 3,
                "function": "__init__",
                "args": ["self", "in_doc", "path_or_stream"],
            },
            "semantic_role": "configured_constructor_dispatch",
        }

    def test_verifies_parameter_forwarding_and_configured_backend(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._dataset(root)
            result = verify_configured_constructor_dispatch(self._edge(), root)

        self.assertEqual(result.get("status"), "passed")
        self.assertEqual(result.get("target_class"), "MetsBackend")
        self.assertTrue(result.get("inputdocument_option_forwarding_verified"))
        self.assertTrue(result.get("default_option_route_verified"))
        self.assertFalse(result.get("proves_runtime_dispatch"))

    def test_rejects_unbound_backend_class(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._dataset(root)
            converter = root / "pkg/document_converter.py"
            converter.write_text(
                converter.read_text(encoding="utf-8").replace("backend=MetsBackend", "backend=OtherBackend"),
                encoding="utf-8",
            )
            result = verify_configured_constructor_dispatch(self._edge(), root)

        self.assertNotEqual(result.get("status"), "passed")

    def test_ccec_requires_static_proof_for_dynamic_constructor_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._dataset(root)
            edge = self._edge()
            edge.update({
                "caller": "pkg.datamodel.document.InputDocument._init_doc",
                "callee": "pkg.backend.mets_backend.MetsBackend.__init__#line_3",
                "callee_kind": "real_function",
                "boundary_callsite": (
                    "pkg/datamodel/document.py:6:_init_doc:backend(self, path_or_stream=path_or_stream)"
                ),
            })
            result = _concrete_ccec_checks(edge, root)

        self.assertTrue(result.get("configured_constructor_dispatch_required"))
        self.assertEqual(
            result.get("configured_constructor_dispatch", {}).get("status"), "passed"
        )


if __name__ == "__main__":
    unittest.main()
