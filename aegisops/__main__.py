"""python -m aegisops [demo|static <repo>|<scan args...>]"""
import sys

from .agent import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
