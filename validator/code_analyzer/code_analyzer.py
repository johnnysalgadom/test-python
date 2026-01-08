from core.constants import JAVA_LANG, CSHARP_LANG, PYTHON_LANG, PHP_LANG
from typing import Optional, Dict
from .analyzer_python import PythonAnalyzer
from .analyzer_php import PHPAnalyzer
from .analyzer_java import JavaAnalyzer
from .analyzer_csharp import CSharpAnalyzer


class CodeAnalyzer:
    """
    Language analyzer orchestrator.
    """

    def __init__(self):
        self.analyzers: Dict[str, object] = {
            "py": PythonAnalyzer(),
            "python": PythonAnalyzer(),
            "php": PHPAnalyzer(),
            "java": JavaAnalyzer(),
            "cs": CSharpAnalyzer(),
            "csharp": CSharpAnalyzer(),
        }

    def detect_language(self, filename: str) -> Optional[str]:
        filename = filename.lower()
        if filename.endswith(".py"):
            return PYTHON_LANG
        if filename.endswith(".php"):
            return PHP_LANG
        if filename.endswith(".java"):
            return JAVA_LANG
        if filename.endswith(".cs"):
            return CSHARP_LANG
        return None

    def analyze_file(self, filename: str, content: str) -> dict:
        lang_key = self.detect_language(filename)
        if not lang_key:
            return {"error": "Language not supported for code analysis."}

        analyzer = self.analyzers.get(lang_key)
        if not analyzer:
            return {"error": "No analyzer found for this language."}

        result = analyzer.analyze(content)
        result["file"] = filename
        return result
