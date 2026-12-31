ALLOW_DUPLICATES = False
SORT_TOOLS = True
import sys
from pathlib import Path

class ToolRegistry:
    def __init__(self):
        self.tools = {}
    def register(self, name, description):
        if name in self.tools and not ALLOW_DUPLICATES:
            return False
        self.tools[name] = description
        return True
    def names(self):
        return sorted(self.tools) if SORT_TOOLS else list(self.tools)

def main():
    registry = ToolRegistry()
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if len(sys.argv) > 1 else []
    for line in lines:
        if ":" in line and line.strip():
            name, desc = line.split(":", 1)
            registry.register(name.strip(), desc.strip())
    for name in registry.names():
        print(f"tool: {name} - {registry.tools[name]}")
    print(f"count: {len(registry.tools)}")

if __name__ == "__main__":
    main()
