"""Tool registry brick: named tools the agent may call, with argument checks.

Source idea: agentic tool-use topic and the single-agent template TOOLS dict.
Provides: tools. Requires: nothing.
"""


class ToolRegistry:
    def __init__(self):
        self._tools = {}

    def register(self, name, func, description=""):
        if not name or not callable(func):
            raise ValueError("a tool needs a name and a function")
        self._tools[name] = {"func": func, "description": description}

    def names(self):
        return sorted(self._tools)

    def describe(self):
        return [{"name": n, "description": self._tools[n]["description"]} for n in self.names()]

    def call(self, name, args=None):
        if name not in self._tools:
            return {"ok": False, "error": "unknown tool: " + str(name)}
        try:
            return {"ok": True, "result": self._tools[name]["func"](**(args or {}))}
        except Exception as exc:  # a failing tool must not crash the agent loop
            return {"ok": False, "error": type(exc).__name__ + ": " + str(exc)}


def default_tools():
    registry = ToolRegistry()
    registry.register("echo", lambda text="": text, "Return the text unchanged.")
    registry.register("add", lambda a=0, b=0: a + b, "Add two numbers.")
    registry.register("word_count", lambda text="": len(str(text).split()), "Count words in text.")
    return registry
