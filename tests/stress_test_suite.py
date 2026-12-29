"""
Code Cleaner - BRUTAL STRESS TEST SUITE
ML Innovations - M. L. McKnight
January 16, 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

OBJECTIVE: Turn Code Cleaner's hair from jet black to icy white.
MISSION: Throw the fucking book at it. No mercy.
"""

import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# v1.1: no hard-coded install path - put the folder that CONTAINS code_cleaner/ on sys.path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
RESULTS_FILE = Path(__file__).resolve().parent / 'STRESS_TEST_RESULTS.txt'

from code_cleaner import CodeCleaner
from code_cleaner.core.base import Language


class StressTestSuite:
    """Brutal stress testing - turn that hair ICY WHITE"""
    
    def __init__(self):
        self.cleaner = CodeCleaner()
        self.failures = []
        self.suite_results = []     # (suite name, passed, failed, seconds)
        self.started = time.time()
    
    def log(self, message, status="INFO"):
        """Log with color coding"""
        symbols = {"PASS": "✅", "FAIL": "❌", "WARN": "⚠️", "INFO": "ℹ️", "CRITICAL": "🔥"}
        symbol = symbols.get(status, "•")
        print(f"{symbol} {message}")
    
    def run_all_tests(self):
        """Execute ALL stress tests"""
        print("\n" + "="*80)
        print("🔨 CODE CLEANER - BRUTAL STRESS TEST SUITE 🔨")
        print("   Turning hair from jet black to icy white...")
        print("="*80 + "\n")
        
        total_passed = 0
        total_failed = 0
        
        test_suites = [
            ("EDGE CASES", self.test_edge_cases),
            ("MALFORMED INPUT", self.test_malformed_input),
            ("EXTREMELY LARGE FILES", self.test_large_files),
            ("DEEPLY NESTED CODE", self.test_deep_nesting),
            ("PATHOLOGICAL CASES", self.test_pathological_cases),
            ("UNICODE & ENCODING", self.test_unicode_encoding),
            ("CONCURRENT OPERATIONS", self.test_concurrent),
            ("MEMORY PRESSURE", self.test_memory_pressure),
            ("ERROR RECOVERY", self.test_error_recovery),
            ("PERFORMANCE LIMITS", self.test_performance_limits),
        ]
        
        for suite_name, suite_func in test_suites:
            print(f"\n{'='*70}")
            print(f"🎯 {suite_name}")
            print(f"{'='*70}")
            
            t0 = time.time()
            try:
                passed, failed = suite_func()
                total_passed += passed
                total_failed += failed
                self.log(f"{suite_name}: {passed} passed, {failed} failed", "INFO")
            except Exception as e:
                passed, failed = 0, 1
                self.log(f"{suite_name} CRASHED: {type(e).__name__}: {str(e)}", "CRITICAL")
                total_failed += 1
                self.failures.append(f"Suite {suite_name}: {type(e).__name__}: {str(e)}")
            self.suite_results.append((suite_name, passed, failed, time.time() - t0))
        
        self.total_passed, self.total_failed = total_passed, total_failed
        self.print_summary(total_passed, total_failed)
        
        return total_failed == 0
    
    def test_edge_cases(self):
        """Test 1: Edge cases"""
        passed, failed = 0, 0
        
        tests = [
            (Language.PYTHON, "", "Empty Python"),
            (Language.JAVASCRIPT, "", "Empty JavaScript"),
            (Language.PYTHON, "x", "Single char Python"),
            (Language.PYTHON, "   \n\n   \t\t   \n", "Only whitespace"),
            (Language.PYTHON, "# comment\n# another\n", "Only comments"),
            (Language.PYTHON, "x = " + "1 + " * 10000 + "1", "10k-char line"),
        ]
        # v1.1: every language gets the same edge inputs
        for lang in Language:
            for code, desc in (("", "empty"), ("<", "lone '<'"), ("{" * 500, "500 open braces"),
                               (" " * 8000 + "x", "8000-space line"), ("\x00", "null byte")):
                tests.append((lang, code, f"{lang.value}: {desc}"))
        
        for language, code, description in tests:
            try:
                self.cleaner.analyze(code, language)
                self.log(f"{description}", "PASS")
                passed += 1
            except Exception as e:
                self.log(f"{description}: {str(e)[:50]}", "FAIL")
                self.failures.append(f"{description}: {str(e)}")
                failed += 1
        
        return passed, failed
    
    def test_malformed_input(self):
        """Test 2: Malformed/broken code"""
        passed, failed = 0, 0
        
        tests = [
            (Language.PYTHON, 'x = "unclosed', "Unclosed string"),
            (Language.JAVASCRIPT, "function f() { if (true) {", "Unclosed braces"),
            (Language.PYTHON, "def def def if while", "Gibberish"),
            (Language.PYTHON, "!@#$%^&*()_+-=[]{}|;':\",./<>?", "Special chars"),
            (Language.SQL, "SELECT FROM WHERE", "Broken SQL"),
        ]
        
        for language, code, description in tests:
            try:
                self.cleaner.analyze(code, language)
                self.log(f"{description} handled gracefully", "PASS")
                passed += 1
            except Exception as e:
                self.log(f"{description} CRASHED: {str(e)[:50]}", "FAIL")
                self.failures.append(f"{description}: {str(e)}")
                failed += 1
        
        return passed, failed
    
    def test_large_files(self):
        """Test 3: Extremely large files"""
        passed, failed = 0, 0
        
        tests = [
            (Language.PYTHON, "def func():\n    pass\n" * 500, "1000-line Python"),
            (Language.JAVASCRIPT, "function f() { return 1; }\n" * 5000, "5000-line JavaScript"),
            (Language.SQL, "SELECT * FROM table;\n" * 10000, "10000-line SQL"),
            (Language.JAVA, "class C {\n  int f(int a) {\n    return a;\n  }\n}\n" * 1000, "5000-line Java"),
            (Language.CSHARP, "class C {\n  int F(int a) {\n    return a;\n  }\n}\n" * 1000, "5000-line C#"),
            (Language.CPP, "int f(int a) {\n  return a;\n}\n" * 2000, "6000-line C++"),
            (Language.GO, "func f(a int) int {\n\treturn a\n}\n" * 2000, "6000-line Go"),
            (Language.RUBY, "def m(a)\n  a\nend\n" * 2000, "6000-line Ruby"),
            (Language.RUST, "fn f(a: i32) -> i32 {\n    a\n}\n" * 2000, "6000-line Rust"),
            (Language.HTML, "<div><p>x</p></div>\n" * 5000, "5000-line HTML"),
            (Language.SCRAWL, "CR0 = identity.derive(seed=0xCAFE, depth=16)\nR1 = identity.verify(CR0, R0)\n"
             "yield R1\n" * 2000, "6000-line SCRAWL"),
        ]
        
        for language, code, description in tests:
            try:
                start = time.time()
                result = self.cleaner.analyze(code, language)
                elapsed = time.time() - start
                if elapsed > 10.0:   # v1.1: too slow counts as a failure
                    self.log(f"{description}: {elapsed:.2f}s (TOO SLOW)", "FAIL")
                    self.failures.append(f"{description}: {elapsed:.2f}s > 10s")
                    failed += 1
                    continue
                self.log(f"{description}: {elapsed:.2f}s, {len(result.issues)} issues", "PASS")
                passed += 1
            except Exception as e:
                self.log(f"{description}: {str(e)[:50]}", "FAIL")
                self.failures.append(f"{description}: {str(e)}")
                failed += 1
        
        return passed, failed
    
    def test_deep_nesting(self):
        """Test 4: Deeply nested structures"""
        passed, failed = 0, 0
        
        # 50-level nested if statements
        deep_python = "x = 1\n"
        for i in range(50):
            deep_python += "    " * i + f"if x == {i}:\n"
            deep_python += "    " * (i + 1) + f"x = {i + 1}\n"
        
        # v1.1: nesting deep enough to exhaust Python's parser (used to crash with RecursionError)
        very_deep_python = "x = " + "(" * 1000 + "1" + ")" * 1000 + "\n"

        # 40-level nested divs
        deep_html = "<html><body>"
        for i in range(40):
            deep_html += f"<div id='level{i}'>"
        deep_html += "Content" + "</div>" * 40 + "</body></html>"
        
        tests = [
            (Language.PYTHON, deep_python, "50-level nested Python"),
            (Language.HTML, deep_html, "40-level nested HTML"),
            (Language.PYTHON, very_deep_python, "1000-level nested Python expression"),
            (Language.JAVASCRIPT, "function f() {" + "if (x) {" * 300 + "}" * 301, "300-level nested JavaScript"),
        ]
        
        for language, code, description in tests:
            try:
                self.cleaner.analyze(code, language)
                self.log(f"{description}", "PASS")
                passed += 1
            except Exception as e:
                self.log(f"{description}: {str(e)[:50]}", "FAIL")
                self.failures.append(f"{description}: {str(e)}")
                failed += 1
        
        return passed, failed
    
    def test_pathological_cases(self):
        """Test 5: Pathological patterns"""
        passed, failed = 0, 0
        
        tests = [
            (Language.PYTHON, "\n".join([f"eval('{i}')" for i in range(100)]), "100 eval() calls"),
            (Language.PYTHON, "\n".join([f'cursor.execute("SELECT * FROM users WHERE id=" + str({i}))' for i in range(50)]), "50 SQL injections"),
            (Language.RUST, "\n".join([f"let x{i} = something().unwrap();" for i in range(100)]), "100 unwrap()"),
            (Language.HTML, "\n".join([f'<button onclick="dangerous{i}()">Click</button>' for i in range(300)]), "300 XSS risks"),
            (Language.SCRAWL, "\n".join([f"TR{64 + i} = tensor.fill(value=1.0)" for i in range(300)]), "300 SCRAWL register overflows"),
        ]
        
        for language, code, description in tests:
            try:
                result = self.cleaner.analyze(code, language)
                self.log(f"{description}: {len(result.issues)} issues found", "PASS")
                passed += 1
            except Exception as e:
                self.log(f"{description}: {str(e)[:50]}", "FAIL")
                self.failures.append(f"{description}: {str(e)}")
                failed += 1
        
        return passed, failed
    
    def test_unicode_encoding(self):
        """Test 6: Unicode/encoding edge cases"""
        passed, failed = 0, 0
        
        tests = [
            (Language.PYTHON, "def 😀():\n    print('🎉')\n", "Emoji Python"),
            (Language.PYTHON, "# 这是注释\ndef 函数():\n    变量 = '值'\n", "Chinese Python"),
            (Language.PYTHON, "# English 中文 العربية 日本語\nx = 'test'\n", "Mixed scripts"),
        ]
        
        for language, code, description in tests:
            try:
                self.cleaner.analyze(code, language)
                self.log(f"{description}", "PASS")
                passed += 1
            except Exception as e:
                self.log(f"{description}: {str(e)[:50]}", "FAIL")
                self.failures.append(f"{description}: {str(e)}")
                failed += 1
        
        return passed, failed
    
    def test_concurrent(self):
        """Test 7: Concurrent operations"""
        passed, failed = 0, 0
        
        self.log("Testing 50 concurrent analyses...", "INFO")
        
        # v1.1: language-appropriate samples (v1.0 fed JavaScript to every analyzer)
        templates = {
            Language.PYTHON: "def test{i}():\n    return {i}\n",
            Language.JAVASCRIPT: "function test{i}() {{ return {i}; }}\n",
            Language.JAVA: "class T{i} {{\n    int test() {{ return {i}; }}\n}}\n",
            Language.GO: "func test{i}() int {{\n\treturn {i}\n}}\n",
            Language.RUST: "fn test{i}() -> i32 {{\n    {i}\n}}\n",
        }
        langs = list(templates)
        samples = []
        for i in range(50):
            lang = langs[i % 5]
            samples.append((lang, templates[lang].format(i=i), f"Concurrent {i} ({lang.value})"))
        
        def analyze_sample(lang, code, desc):
            try:
                self.cleaner.analyze(code, lang)
                return (True, desc)
            except Exception as e:
                return (False, f"{desc}: {str(e)}")
        
        try:
            with ThreadPoolExecutor(max_workers=10) as executor:
                futures = [executor.submit(analyze_sample, lang, code, desc) for lang, code, desc in samples]
                
                for future in as_completed(futures):
                    success, info = future.result()
                    if success:
                        passed += 1
                    else:
                        failed += 1
                        self.failures.append(info)
            
            self.log(f"Concurrent test: {passed}/50 succeeded", "PASS" if passed == 50 else "WARN")
        except Exception as e:
            self.log(f"Concurrent test CRASHED: {str(e)}", "FAIL")
            failed = 50
        
        return passed, failed
    
    def test_memory_pressure(self):
        """Test 8: Memory pressure"""
        passed, failed = 0, 0
        
        self.log("Testing 100 rapid analyses...", "INFO")
        
        try:
            for i in range(100):
                size = (i + 1) * 50
                code = "def func():\n    pass\n" * size
                self.cleaner.analyze(code, Language.PYTHON)
            
            self.log("Memory pressure: 100/100 complete", "PASS")
            passed = 100
        except Exception as e:
            self.log(f"Memory pressure FAILED: {str(e)}", "FAIL")
            self.failures.append(f"Memory pressure: {str(e)}")
            failed = 1
        
        return passed, failed
    
    def test_error_recovery(self):
        """Test 9: Error recovery"""
        passed, failed = 0, 0
        
        tests = [
            (Language.PYTHON, None, "None input"),
            (Language.JAVASCRIPT, 12345, "Integer input"),
        ]
        
        for language, code, description in tests:
            try:
                self.cleaner.analyze(code, language)
                self.log(f"{description}: Accepted invalid", "WARN")
                failed += 1
            except (TypeError, AttributeError):
                self.log(f"{description}: Rejected properly", "PASS")
                passed += 1
            except Exception as e:
                self.log(f"{description}: Unexpected error", "FAIL")
                self.failures.append(f"{description}: {str(e)}")
                failed += 1
        
        # Test recovery
        try:
            try:
                self.cleaner.analyze(None, Language.PYTHON)
            except:
                pass
            
            self.cleaner.analyze("def test():\n    pass\n", Language.PYTHON)
            self.log("System recovered after error", "PASS")
            passed += 1
        except Exception as e:
            self.log("System did not recover", "FAIL")
            self.failures.append(f"Recovery: {str(e)}")
            failed += 1
        
        return passed, failed
    
    def test_performance_limits(self):
        """Test 10: Performance limits"""
        passed, failed = 0, 0
        
        sizes = [100, 500, 1000, 2500, 5000]
        
        for size in sizes:
            code = "def func():\n    pass\n" * size
            
            try:
                start = time.time()
                self.cleaner.analyze(code, Language.PYTHON)
                elapsed = time.time() - start
                
                if elapsed < 5.0:
                    self.log(f"{size*2}-line Python: {elapsed:.3f}s", "PASS")
                    passed += 1
                else:   # v1.1: slow is reported as a failure, not a pass
                    self.log(f"{size*2}-line Python: {elapsed:.3f}s (SLOW)", "FAIL")
                    self.failures.append(f"{size*2}-line Python: {elapsed:.3f}s > 5s")
                    failed += 1
            except Exception as e:
                self.log(f"{size*2}-line Python: FAILED", "FAIL")
                self.failures.append(f"{size*2}-line: {str(e)}")
                failed += 1
        
        return passed, failed
    
    def print_summary(self, total_passed, total_failed):
        """Print final verdict"""
        print("\n" + "="*80)
        print("🔥 STRESS TEST VERDICT 🔥")
        print("="*80)
        print(f"\n✅ PASSED: {total_passed}")
        print(f"❌ FAILED: {total_failed}")
        total = total_passed + total_failed
        pass_rate = (total_passed / total * 100) if total > 0 else 0
        print(f"📈 PASS RATE: {pass_rate:.1f}%")
        
        if self.failures:
            print(f"\n⚠️  FAILURES ({len(self.failures)}):")
            for i, failure in enumerate(self.failures[:5], 1):
                print(f"   {i}. {failure[:80]}")
            if len(self.failures) > 5:
                print(f"   ... and {len(self.failures) - 5} more")
        
        print("\n" + "="*80)
        
        # v1.1: honest verdict - any failure is a failure
        if total_failed == 0:
            print("🎉 VERDICT: PASSED - every stress test passed")
        else:
            print(f"❌ VERDICT: FAILED - {total_failed} stress test(s) failed")
        
        print("="*80 + "\n")


def main():
    suite = StressTestSuite()
    success = suite.run_all_tests()
    elapsed = time.time() - suite.started
    
    # Save results next to this file (v1.1: no hard-coded path)
    lines = ["=" * 80, "CODE CLEANER - STRESS TEST RESULTS", "ML Innovations - M. L. McKnight",
             f"Date: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}",
             f"Python: {sys.version.split()[0]}", "=" * 80,
             f"Passed: {suite.total_passed}", f"Failed: {suite.total_failed}",
             f"Total time: {elapsed:.1f}s", "", "Per suite (passed / failed / seconds):"]
    for name, p, f, secs in suite.suite_results:
        lines.append(f"  {name:<24} {p:>4} / {f:<3} {secs:7.2f}s")
    if suite.failures:
        lines += ["", "Failures:"] + [f"  - {x}" for x in suite.failures]
    lines += ["", "VERDICT: " + ("PASSED" if success else "FAILED")]
    try:
        RESULTS_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"📄 Results saved to: {RESULTS_FILE}\n")
    except OSError as e:
        print(f"⚠️  Could not write {RESULTS_FILE}: {e}\n")
    
    return 0 if success else 1


if __name__ == "__main__":
    exit(main())
