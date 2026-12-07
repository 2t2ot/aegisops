import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from seeded_apps import serve

if __name__ == "__main__":
    serve(sys.argv[1], int(sys.argv[2]))
