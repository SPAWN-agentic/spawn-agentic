MAX_QUEUE_SIZE = 100
PROCESS_ORDER = "fifo"
import sys
from collections import deque
from pathlib import Path

class TaskQueue:
    def __init__(self):
        self.queue = deque()
    def add(self, task):
        if len(self.queue) < MAX_QUEUE_SIZE:
            self.queue.append(task)
    def process_all(self):
        done = 0
        while self.queue:
            task = self.queue.popleft()
            print(f"done: {task}")
            done += 1
        return done

def main():
    queue = TaskQueue()
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if len(sys.argv) > 1 else []
    for line in lines:
        if line.strip():
            queue.add(line.strip())
    print(f"order: {PROCESS_ORDER}")
    done = queue.process_all()
    print(f"processed: {done}")

if __name__ == "__main__":
    main()
