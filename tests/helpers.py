from pathlib import Path

FIX = Path(__file__).parent / "fixtures"


def lines(name):
    return (FIX / name).read_text().splitlines()
