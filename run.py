"""Запуск ArchLab: python3 run.py [порт]"""
import sys

from archlab.server import run

if __name__ == "__main__":
    run(int(sys.argv[1]) if len(sys.argv) > 1 else 8765)
