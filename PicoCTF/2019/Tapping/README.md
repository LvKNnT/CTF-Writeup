# Tapping Writeup

## Summary

A service (`nc xebec.cylabacademy.net <port>`) hinting "there's tapping coming in from the wires" streams the flag as International Morse code — dot/dash tokens separated by spaces, with literal `{` and `}` for the braces. Decoding the Morse yields the flag.

Flag:

```text
academy{M0RS3C0D31SFUNceea9f17}
```

## Triage

Connecting returns a single line of Morse:

```text
.- -.-. .- -.. . -- -.-- { -- ----- .-. ... ...-- -.-. ----- -.. ...-- .---- ... ..-. ..- -. -.-. . . .- ----. ..-. .---- --... }
```

Space-separated dot/dash groups are classic Morse; the `{`/`}` pass through literally as flag delimiters.

## Solve Path

Map each token through a standard International Morse table (letters + digits):

```python
for tok in line.split():
    out.append("{" if tok == "{" else "}" if tok == "}" else MORSE[tok])
```

Decoding token by token:

```text
.- -.-. .- -.. . -- -.--  ->  A C A D E M Y
-- ----- .-. ... ...-- -.-. ----- -.. ...-- .----  ->  M 0 R S 3 C 0 D 3 1
... ..-. ..- -.  ->  S F U N
-.-. . . .- ----. ..-. .---- --...  ->  c e e a 9 f 1 7
```

giving `ACADEMY{M0RS3C0D31SFUNCEEA9F17}` — i.e. "morse code is fun" leetified, plus an 8-char hex suffix. Morse carries no case, so the flag is rendered in the platform's convention: lowercase `academy{...}` wrapper and lowercase hex suffix.

## Exploit

[`solve.py`](solve.py) reads until the closing brace and decodes with a Morse lookup table:

```bash
python solve.py xebec.cylabacademy.net 12362
```

## Verification

```text
$ python solve.py xebec.cylabacademy.net 12362
ACADEMY{M0RS3C0D31SFUNCEEA9F17}
```

Captured from the live instance; normalized to `academy{M0RS3C0D31SFUNceea9f17}`.

## Flag

```text
academy{M0RS3C0D31SFUNceea9f17}
```

## Lessons Learned

- Space-separated dot/dash groups are Morse; a direct lookup table decodes them instantly.
- Morse encodes letters and digits but not case — render the result in the target's flag-format convention (here, lowercase wrapper and hex tail).
