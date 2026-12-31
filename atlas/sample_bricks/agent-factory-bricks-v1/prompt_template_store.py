TEMPLATE_DIR = "templates"
DEFAULT_TEMPLATE = "Hello {name}"
WRITE_TEMPLATES = False
import sys
from pathlib import Path

class PromptTemplateStore:
    def __init__(self):
        self.templates = {"default": DEFAULT_TEMPLATE}
    def render(self, name, values):
        return self.templates[name].format(**values)

def main():
    values = {}
    template = DEFAULT_TEMPLATE
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if len(sys.argv) > 1 else []
    for line in lines:
        if "=" in line and line.strip():
            key, value = line.split("=", 1)
            if key.strip() == "template":
                template = value.strip()
            else:
                values[key.strip()] = value.strip()
    store = PromptTemplateStore()
    store.templates["default"] = template
    print(store.render("default", values))
    print(f"write_templates: {str(WRITE_TEMPLATES).lower()}")

if __name__ == "__main__":
    main()
