import array
import wave
from itertools import groupby
from pathlib import Path

HERE = Path(__file__).parent

CODE = dict(zip(
    ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. "
    "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----.".split(),
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))

with wave.open(str(HERE / "morse_chal.wav")) as w:
    rate, ch = w.getframerate(), w.getnchannels()
    samples = array.array("h", w.readframes(w.getnframes()))[::ch]

step = rate // 100  # 10 ms windows
level = [max(map(abs, samples[i:i + step])) for i in range(0, len(samples), step)]
on = [v > max(level) / 4 for v in level]
runs = [(k, len(list(g))) for k, g in groupby(on)]
unit = min(n for k, n in runs if k)

symbols, out = "", ""
for tone, n in runs:
    if tone:
        symbols += "." if n < 2 * unit else "-"
    elif n > 2 * unit:
        out += CODE.get(symbols, "")
        symbols = ""
        if n > 5 * unit:
            out += "_"
out = (out + CODE.get(symbols, "")).strip("_")
print("academy{" + out + "}")
