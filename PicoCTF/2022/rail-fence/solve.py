from pathlib import Path

HERE = Path(__file__).parent

cipher, rails = (HERE / "message.txt").read_text().strip("\n"), 4
period = 2 * (rails - 1)
order = sorted(range(len(cipher)), key=lambda i: min(i % period, period - i % period))
plain = [""] * len(cipher)
for ch, pos in zip(cipher, order):
    plain[pos] = ch
print("".join(plain))
