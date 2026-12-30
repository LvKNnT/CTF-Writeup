# Guess My Cheese (Part 1) Writeup

## Summary

An interactive challenge reached with `nc chatelaine.cylabacademy.net <port>` (host and port appear at launch). The server encrypts a secret "cheese" with a random monoalphabetic substitution and offers an oracle to encrypt cheeses of your choice. Learning the substitution from a couple of oracle queries decrypts the secret. The catch: each session allows only three actions, and the winning answer is the full decrypted plaintext, not just the cheese name. The cheese list is provided as [`cheese_list.txt`](cheese_list.txt).

Flag:

```text
academy{ChEeSy8b0897b1}
```

## Triage

On connect the server shows an encrypted secret and a menu:

```text
Here's my secret cheese -- if you're Squeexy, you'll be able to guess it:  IUROXQUP
Hint: The cheeses are top secret and limited edition, so they might look different from cheeses you're used to!
Commands: (g)uess my cheese or (e)ncrypt a cheese
```

The `encrypt` option is a chosen-plaintext oracle, but it only encrypts cheeses that appear in `cheese_list.txt`. Both the secret and the oracle regenerate each connection.

## Solve Path

### Identifying the cipher

Encrypting a few known cheeses in one session shows a length-preserving letter cipher that leaves spaces in place:

```text
Cheddar    -> XGLEEJY
Mozzarella -> WOJJSPCNNS
Gorgonzola -> UOPUOFJONS
```

Within a session, the same plaintext letter always maps to the same cipher letter regardless of position — `Mozzarella` sends both `A`s (positions 4 and 9) to `S`, and `Gorgonzola` agrees on `O->O`, `R->P`, `A->S`, `L->N`, `Z->J`. So it is a **monoalphabetic substitution**, with a fresh random alphabet each connection (an earlier session happened to be the shift `+8`, another was unrelated).

### The real answer is the full plaintext

The secret is longer than the matching cheese. Decrypting examples gives `TETILLA` + `ETJ`, `KLOSTERKAESE` + `TSZ`, `COQUETDALE` + `YXY`: every secret is a cheese plus three trailing characters. Guessing just the cheese name is rejected — that is what the hint "they might look different from cheeses you're used to" means. The server encrypted `cheese + 3 random chars`, so the guess must be that entire decrypted string.

### The three-action budget

Each session locks after three actions (the "chances" counter), so the plan is: spend at most two actions on encryption, keep one for the guess. Two probe cheeses are chosen to cover as many of the 26 letters as possible:

```python
best = max(CHEESES, key=lambda c: len(set(norm(c)) - have))
```

The first probe is encrypted; the second only if the secret still contains an uncovered letter. If a letter is still missing, the script reconnects for a fresh secret. Then the secret is decrypted with the inverse map and submitted whole:

```python
inv = {v: k for k, v in sub.items()}
plaintext = "".join(inv[ch] if ch.isalpha() else ch for ch in secret)
```

## Exploit

[`solve_part1.py`](solve_part1.py) connects, encrypts one or two coverage probes, decrypts the secret, and submits the full plaintext, retrying with a fresh secret if a letter is uncovered. Run it from this folder (it reads `cheese_list.txt`) with the launched host and port:

```bash
python solve_part1.py chatelaine.cylabacademy.net 21711
```

Key helpers:

- `pick_probes`: greedily chooses two cheeses covering the most distinct letters.
- `attempt`: one connection — learns the substitution, decrypts the secret, guesses it; returns the flag or `None` to retry.

## Verification

```text
$ python solve_part1.py chatelaine.cylabacademy.net 21711
...
secret 'NMSUERKBBMBOS' guess 'TOSCANELLOLYS' -> ...That's my cheese!
Here's the password to the cloning room:  academy{ChEeSy8b0897b1}
academy{ChEeSy8b0897b1}
```

The flag was captured from the live instance during this session.

## Flag

```text
academy{ChEeSy8b0897b1}
```

## Lessons Learned

- A chosen-plaintext oracle turns a secret substitution cipher into a lookup: encrypt known values to build the alphabet.
- Within a monoalphabetic cipher, a letter repeated at different positions mapping to the same output confirms the cipher type.
- Respect the interaction budget: here only two of three actions could be spent learning the key, so probes were chosen for maximum letter coverage.
- Read what was actually encrypted — the secret was `cheese + salt`, so the answer was the whole plaintext, not the cheese name alone.
