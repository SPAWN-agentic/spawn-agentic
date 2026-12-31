PROJECT_NAME = "ATLAS Project"
INCLUDE_USAGE = True
WRITE_README = False
import sys
from pathlib import Path

def build_readme(description):
    lines = [f"# {PROJECT_NAME}", "", description]
    if INCLUDE_USAGE:
        lines += ["", "## Usage", "", "Run the app from the command line."]
    return "\n".join(lines)

def main():
    description = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else "A project."
    text = build_readme(description)
    print(text)
    if WRITE_README:
        Path("README.md").write_text(text + "\n", encoding="utf-8")

if __name__ == "__main__":
    main()
