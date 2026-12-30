# Waves over a Lambda Writeup

## Summary

A service (`nc xebec.cylabacademy.net <port>`) prints a monoalphabetic substitution cipher: a one-line header `congrats here is your flag - <encrypted flag>` followed by an enciphered English passage (an excerpt of Conrad's *Heart of Darkness*). The substitution key is randomized per connection, but two reliable cribs pin almost the whole key; a short brute-force over the English body (scored by bigram frequencies) fills the rest.

Flag:

```text
academy{frequency_is_c_over_lambda_arhmenpoda}
```

## Triage

Connecting shows a dashed banner, then one header line and a long body:

```text
nsfwbcqk jlbl gk yszb tdcw - tblazlfny_gk_n_solb_dcvuhc_cbjvlfeshc
...
ulqxllf zk qjlbl xck, ck g jcol cdblchy kcgh ksvlxjlbl, qjl usfh st qjl klc. ...
```

Reconnecting gives *different* ciphertext for the same plaintext — so the key is a fresh random monoalphabetic substitution each time. The header's first words are always the fixed string `congrats here is your flag`, and the body is ordinary English, both of which make the substitution easy to recover.

## Solve Path

### Two cribs pin most of the key

The header line splits on ` - ` into a known crib and the encrypted flag:

- Left side always deciphers to `congrats here is your flag` → ~15 letters.
- The flag always begins `frequency_is_c_over_lambda_` → adds `q, v, m, b, d`.

Mapping both cribs letter-for-letter fixes 20 of 26 letters:

```python
crib_part, cipher_flag = header.split(" - ", 1)
key = {}
for c, p in list(zip(crib_part, "congrats here is your flag")) + \
            list(zip(cipher_flag, "frequency_is_c_over_lambda_")):
    if c.isalpha() and p.isalpha():
        key[c] = p
```

### Brute-force the rest on the English body

Only 6 letters remain (the rare ones — `j, k, p, w, x, z` territory). Word-count scoring is too weak to place them (an early run produced `arhmen**k**oda`), so score each of the `6! = 720` assignments by **English bigram frequency** over the decoded body and keep the best:

```python
def score(text):
    return sum(BIGRAMS.get(text[i:i+2], 0.0) for i in range(len(text)-1))

for perm in itertools.permutations(rem_p):
    k = dict(key, **dict(zip(rem_c, perm)))
    sc = score("".join(k.get(c, c) for c in body))
    if sc > best_sc:
        best, best_sc = k, sc
```

Bigram scoring correctly prefers `periods`, `approach`, `upper` (real bigrams `pe/pr/ap/up`) over the garbage `keriods`/`akkroach` a wrong letter would produce — resolving the final letter to `p`.

Decoding the flag token with the recovered key gives `frequency_is_c_over_lambda_arhmenpoda` (the plaintext is constant across connections; only its encipherment changes).

## Exploit

[`solve.py`](solve.py) connects, reads the header + body, seeds the key from both cribs, brute-forces the remaining letters with bigram scoring, and prints the flag:

```bash
python solve.py xebec.cylabacademy.net 47884
```

Key pieces: `recv_all` (drain the banner), the two-crib seeding block, `score` (bigram fitness), and the `itertools.permutations` search over the unmapped letters.

## Verification

```text
$ python solve.py xebec.cylabacademy.net 47884
FLAG: academy{frequency_is_c_over_lambda_arhmenpoda}
```

Confirmed by solving two independent connections (different keys) — both yield the same plaintext.

## Flag

```text
academy{frequency_is_c_over_lambda_arhmenpoda}
```

## Lessons Learned

- A monoalphabetic substitution falls to a known-plaintext crib: a fixed header phrase plus a known flag prefix can pin most of the alphabet directly, regardless of a per-connection random key.
- When only a few rare letters remain, brute-force the small permutation space rather than hill-climbing the full key.
- Bigram/n-gram frequency scoring beats word-list matching for placing low-frequency letters, which rarely appear in a short common-word list but still shape valid English bigrams.
