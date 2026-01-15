import sys
from log_analyzer.easy import run_easy
from log_analyzer.medium import run_medium
from log_analyzer.hard import run_hard

def main():
    if len(sys.argv) < 3:
        print("Usage: python -m log_analyzer <easy|medium|hard> <logfile>")
        sys.exit(1)

    level = sys.argv[1]
    logfile = sys.argv[2]

    if level == "easy":
        run_easy(logfile)
    elif level == "medium":
        run_medium(logfile)
    elif level == "hard":
        run_hard(logfile)
    else:
        print("Invalid level: easy | medium | hard")
        sys.exit(1)

if __name__ == "__main__":
    main()

