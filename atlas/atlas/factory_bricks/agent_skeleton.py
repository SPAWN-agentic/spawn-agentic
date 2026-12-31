"""Agent skeleton brick: a loop that asks a model, calls tools, and stops on an answer or step limit.

Source idea: template_single_agent.py (MAX_STEPS, TOOLS, stop on "final").
Provides: agent. Requires: llm, tools.
The model is asked for one JSON decision per step: {"action": "<tool>", "args": {...}} or
{"action": "final", "args": {"answer": "..."}}. A plain-text reply is taken as the final answer.
"""
import json


def parse_decision(text):
    text = str(text or "").strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return data if isinstance(data, dict) and "action" in data else None


class Agent:
    def __init__(self, llm, tools, memory=None, log=None, max_steps=6):
        self.llm = llm
        self.tools = tools
        self.memory = memory
        self.log = log
        self.max_steps = max(1, int(max_steps))

    def _prompt(self, task, history):
        lines = ["Reply with JSON only.", "Tools: " + ", ".join(self.tools.names()), "Task: " + str(task)]
        if self.memory is not None:
            for item in self.memory.recall(task, limit=3):
                lines.append("Remembered: " + item.get("text", ""))
        for item in history:
            lines.append("Step result: " + json.dumps(item, sort_keys=True))
        return "\n".join(lines)

    def run(self, task):
        history = []
        for step in range(1, self.max_steps + 1):
            reply = self.llm(self._prompt(task, history))
            text = reply.get("text", "") if isinstance(reply, dict) else str(reply)
            decision = parse_decision(text)
            if decision is None:
                answer = text.strip() or "No answer."
                return {"answer": answer, "steps": step, "history": history, "stopped": "plain answer"}
            if decision["action"] == "final":
                answer = str((decision.get("args") or {}).get("answer", ""))
                if self.memory is not None:
                    self.memory.remember(str(task) + " -> " + answer)
                return {"answer": answer, "steps": step, "history": history, "stopped": "final"}
            result = self.tools.call(decision["action"], decision.get("args") or {})
            history.append({"tool": decision["action"], "result": result})
            if self.log is not None:
                self.log.write("tool", name=decision["action"], ok=result.get("ok"))
        return {"answer": "Stopped after the step limit.", "steps": self.max_steps, "history": history,
                "stopped": "step limit"}
