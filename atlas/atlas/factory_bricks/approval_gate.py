"""Approval gate brick: actions that change things wait for a yes.

Source idea: blueprint recipes "human gate" and improvement pack undo-everything.
Provides: gate. Requires: nothing.
"""


class ApprovalGate:
    def __init__(self):
        self.pending = None

    def request(self, action, detail=""):
        self.pending = {"action": str(action), "detail": str(detail)}
        return dict(self.pending, approved=False)

    def approve(self, confirm):
        if self.pending is None:
            return {"approved": False, "reason": "nothing is waiting"}
        item = self.pending
        self.pending = None
        if confirm is True:
            return dict(item, approved=True)
        return dict(item, approved=False, reason="not approved")
