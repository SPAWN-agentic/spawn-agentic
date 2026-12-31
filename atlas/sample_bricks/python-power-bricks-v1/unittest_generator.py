"""Generate a unittest test file skeleton for a function. Stdlib only, no network, no deleting files."""
import sys, os
TEST_CLASS_PREFIX = "Test"  # Test class name prefix
EXAMPLE_CASES = 3  # Number of smoke-test methods to generate

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import re

def main():
    spec=read_input().strip()  # e.g. add(a, b)
    name=re.match(r"(\w+)\(([^)]*)\)",spec).group(1)
    args=re.match(r"(\w+)\(([^)]*)\)",spec).group(2)
    arg_count=len([a for a in args.split(",") if a.strip()])
    print("import unittest")
    print(f"from module import {name}")
    print()
    print(f"class {TEST_CLASS_PREFIX}{name.capitalize()}(unittest.TestCase):")
    for i in range(1,EXAMPLE_CASES+1):
        print(f"    def test_case_{i}(self):")
        arglist=", ".join(str(i) for _ in range(arg_count))
        print(f"        result = {name}({arglist})")
        print("        self.assertIsNotNone(result)")
    print()
    print('if __name__ == "__main__":')
    print("    unittest.main()")

if __name__ == "__main__":
    main()
