MAX_STEPS = 3
STOP_WORD = "done"
import sys
from pathlib import Path

def run_agent(goal):
    print(f"agent_loop: goal={goal}")
    steps = ["plan", "act tool=echo", f"observe {STOP_WORD}"]
    for i, step in enumerate(steps[:MAX_STEPS], 1):
        print(f"step {i}: {step}")
    print("stop: condition met")

def main():
    goal = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else "demo goal"
    run_agent(goal)

if __name__ == "__main__":
    main()
