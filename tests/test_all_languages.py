"""
Code Cleaner Test Suite
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import sys
from pathlib import Path

# v1.1: runnable from anywhere - put the folder that CONTAINS code_cleaner/ on sys.path
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from code_cleaner.core.base import Language
from code_cleaner.code_cleaner import CodeCleaner


# Test samples for each language
TEST_SAMPLES = {
    Language.PYTHON: '''
def test_function():
    x = eval("1+1")
    password = "hardcoded123"
    return x
''',
    
    Language.JAVASCRIPT: '''
function test() {
    eval("dangerous code");
    var oldVar = 5;
    innerHTML = userInput;
}
''',

    Language.TYPESCRIPT: '''
function test(userInput: string): void {
    eval(userInput as any);
    // @ts-ignore
    document.body.innerHTML = userInput;
}
''',
    
    Language.JAVA: '''
public class Test {
    public void test() {
        Runtime.getRuntime().exec("ls");
        String password = "secret123";
    }
}
''',
    
    Language.CSHARP: '''
public class Test {
    public void TestMethod() {
        Process.Start("cmd.exe");
        string apiKey = "key123";
    }
}
''',
    
    Language.CPP: '''
void test() {
    char buffer[10];
    strcpy(buffer, input);
    system("ls");
}
''',
    
    Language.SQL: '''
SELECT * FROM users;
DELETE FROM records;
''',
    
    Language.GO: '''
package main

func test() {
    err := doSomething()
    exec.Command("ls").Run()
}
''',
    
    Language.RUBY: '''
def test
    eval(user_input)
    password = "secret"
end
''',
    
    Language.RUST: '''
fn test() {
    let result = something().unwrap();
    unsafe {
        dangerous_operation();
    }
}
''',
    
    Language.HTML: '''
<html>
<img src="test.jpg">
<div onclick="alert()">Click</div>
</html>
''',

    Language.SCRAWL: '''
# SCRAWL (ROSETTA) program
TR64 = tensor.fill(value=1.0)
R2 = consensus.commit(proposal_1)
halt
'''
}


# v1.1: each sample must produce these findings (message fragments) for the test to pass
EXPECTED = {
    Language.PYTHON: ['eval', 'Hardcoded password'],
    Language.JAVASCRIPT: ['eval', 'innerHTML'],
    Language.TYPESCRIPT: ['eval', 'innerHTML', '@ts-ignore'],
    Language.JAVA: ['Runtime.exec', 'Hardcoded password'],
    Language.CSHARP: ['Process.Start', 'Hardcoded API key'],
    Language.CPP: ['strcpy', 'system'],
    Language.SQL: ['SELECT *', 'without WHERE'],
    Language.GO: ['Error not checked'],
    Language.RUBY: ['eval'],
    Language.RUST: ['unwrap', 'unsafe'],
    Language.HTML: ['alt attribute', 'onclick'],
    Language.SCRAWL: ['outside the TR register bank', 'commit without an identity.verify'],
}


def main():
    """Run comprehensive tests on all supported languages"""
    cleaner = CodeCleaner()
    
    print("\n" + "="*80)
    print(" CODE CLEANER - COMPREHENSIVE TEST SUITE")
    print(" ML Innovations - M. L. McKnight")
    print(" January 16, 2026")
    print("="*80 + "\n")
    
    results = {}
    
    for language, code in TEST_SAMPLES.items():
        print(f"\nTesting {language.value.upper()}...")
        print("-" * 60)
        
        try:
            result = cleaner.analyze(code, language)
            results[language] = result
            
            print(f"✅ Analysis Complete")
            print(f"   Issues Found: {len(result.issues)}")
            print(f"   Quality Score: {result.quality_score}/100")
            
            if result.issues:
                print(f"\n   Top Issues:")
                for issue in result.issues[:3]:
                    print(f"   - {issue.severity.value.upper()}: {issue.message} (Line {issue.line})")
            
            messages = ' | '.join(i.message.lower() for i in result.issues)
            missing = [m for m in EXPECTED[language] if m.lower() not in messages]
            internal = [i for i in result.issues if getattr(i, 'rule_id', None) == 'internal-error']
            if missing or internal or not (0 <= result.quality_score < 100):
                print(f"❌ FAIL: missing={missing} internal_errors={len(internal)}")
                results[language] = None
                continue
            print(f"   Expected findings present: {EXPECTED[language]}")
            print(f"   Status: PASS")
            
        except Exception as e:
            print(f"❌ FAIL: {str(e)}")
            results[language] = None
    
    # Summary
    print("\n" + "="*80)
    print(" TEST SUMMARY")
    print("="*80)
    
    passed = sum(1 for r in results.values() if r is not None)
    failed = len(results) - passed
    
    print(f"\n✅ Passed: {passed}/{len(results)}")
    print(f"❌ Failed: {failed}/{len(results)}")
    
    if failed == 0:
        print("\n🎉 ALL TESTS PASSED - CODE CLEANER IS FULLY OPERATIONAL")
        return 0
    else:
        print("\n⚠️  Some tests failed")
        return 1


if __name__ == "__main__":
    exit(main())
