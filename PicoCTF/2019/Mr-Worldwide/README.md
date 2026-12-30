# Mr-Worldwide Writeup

## Summary

A geography puzzle. `message.txt` holds twelve coordinate pairs inside the flag braces, and each stands for the first letter of a city.

Flag:

```text
academy{KODIAK_ALASKA}
```

## Triage

The message has six pairs, an underscore, then six more:

```text
academy{(35.028309, 135.753082)(46.469391, 30.740883)...(3.140853, 101.693207)_(9.005401, 38.763611)...}
```

Values within 90 and 180 degrees are latitude and longitude. One pair per character fits two six-letter words.

## Solve Path

Each location was identified from its coordinates:

| Coordinates | City | Letter |
|---|---|---|
| 35.03, 135.75 | Kyoto | K |
| 46.47, 30.74 | Odesa | O |
| 39.76, -84.19 | Dayton | D |
| 41.02, 28.98 | Istanbul | I |
| 24.47, 54.37 | Abu Dhabi | A |
| 3.14, 101.69 | Kuala Lumpur | K |
| 9.01, 38.76 | Addis Ababa | A |
| -3.99, -79.20 | Loja | L |
| 52.38, 4.90 | Amsterdam | A |
| 41.09, -73.86 | Sleepy Hollow | S |
| 57.79, -152.41 | Kodiak | K |
| 31.21, 29.92 | Alexandria | A |

The initials spell `KODIAK_ALASKA`. The eleventh point is in Kodiak, Alaska itself, which supports the reading. The city names were recognised from the coordinates, without an online lookup.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{KODIAK_ALASKA}
```

## Flag

```text
academy{KODIAK_ALASKA}
```

## Lessons Learned

- Pairs of decimals within 90 and 180 are usually coordinates.
- Count the groups: one per letter suggests taking initials.
