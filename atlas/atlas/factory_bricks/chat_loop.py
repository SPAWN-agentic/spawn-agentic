"""Chat loop brick: a simple back-and-forth chat with the local model, with optional memory.

Source idea: single-agent template, reduced to plain conversation.
Provides: chat. Requires: llm.
"""


class ChatSession:
    def __init__(self, llm, memory=None, system="You are a helpful offline assistant."):
        self.llm = llm
        self.memory = memory
        self.system = system
        self.turns = []

    def say(self, message):
        prompt = self.system + "\n"
        for user, reply in self.turns[-4:]:
            prompt += "User: " + user + "\nAssistant: " + reply + "\n"
        prompt += "User: " + str(message) + "\nAssistant:"
        reply = self.llm(prompt)
        text = reply.get("text", "") if isinstance(reply, dict) else str(reply)
        text = text.strip()
        self.turns.append((str(message), text))
        if self.memory is not None:
            self.memory.remember("chat: " + str(message))
        return text
