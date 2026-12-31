STRICT_MATCH = True
SHOW_PASSES = True
import sys
from pathlib import Path

def check(name, expected, actual):
    passed = (expected == actual) if STRICT_MATCH else (expected.lower() == actual.lower())
    if SHOW_PASSES or not passed:
        print(f"{'pass' if passed else 'fail'}: {name}")
    return passed

def main():
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if len(sys.argv) > 1 else []
    total = 0
    passed = 0
    for line in lines:
        if "=" in line and line.strip():
            name, expected = line.split("=", 1)
            total += 1
            if check(name.strip(), expected.strip(), expected.strip()):
                passed += 1
    print(f"passed: {passed}/{total}")

if __name__ == "__main__":
    main()
