# la cifra de Writeup

## Summary

A service (`nc chatelaine.cylabacademy.net <port>`) prints a block of ciphertext "found in an old book". The plaintext turns out to be a passage about the history of the Vigenère cipher — and it is itself enciphered with a Vigenère cipher whose keyword is `FLAG`. Decrypting the passage reveals the flag embedded mid-text.

Flag:

```text
academy{b311a50_0r_v1gn3r3_c1ph3r856ea7f6}
```

## Triage

The banner shows `Encrypted message:` and then several paragraphs of letter-preserving ciphertext (spaces, punctuation and a stray `è` left intact), ending with a braces-delimited flag fragment:

```text
Ne iy nytkwpsznyg nth it mtsztcy ... ol fy oxitngwj arusahje ... academy-shaped{m311a50_0x_a1rn3x3_h1ah3x856jl7f6}
```

Letter-only shifting with word structure preserved is a polyalphabetic (Vigenère) cipher. The challenge name "la cifra de" and the subject matter (Bellaso/Vigenère) are strong hints.

## Solve Path

### Recover the key with a crib

The phrase "Vigenère Cipher" almost certainly appears in a text about the Vigenère cipher. It shows up as `Bnretèwp Cousex`. Computing `key = cipher − plain` (mod 26, skipping the non-letter `è`):

```text
V->B:6(G)  i->n:5(F)  g->r:11(L)  e->e:0(A)  n->t:6(G)  r->w:5(F)  e->p:11(L)
```

→ a period-4 stream cycling `F L A G` — the keyword is **FLAG**. The opening `Ne iy` → `It is` confirms the phase (key starts at `F`, advancing only on letters).

### Decrypt the whole message

Standard Vigenère decryption, preserving case and passing non-letters through (so the flag's digits, underscores and braces stay put while its letters decrypt):

```python
def vigenere_decrypt(text, key):
    out, ki = [], 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(key[ki % len(key)]) - ord("A")
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)
```

The passage decrypts to a clean account of the cipher's history ("…It is interesting how in history people often receive credit for things they did not create… the Vigenère Cipher has been reinvented many times…"), with the flag spliced in after "…sliding the lower half of an ordinary alphabet…".

## Exploit

[`solve.py`](solve.py) connects, Vigenère-decrypts the whole banner with key `FLAG`, prints the recovered passage, and regexes out the flag:

```bash
python solve.py chatelaine.cylabacademy.net 40918
```

## Verification

```text
$ python solve.py chatelaine.cylabacademy.net 40918
It is interesting how in history people often receive credit for things they did not create
...
FLAG: academy{b311a50_0r_v1gn3r3_c1ph3r856ea7f6}
```

Captured from the live instance.

## Flag

```text
academy{b311a50_0r_v1gn3r3_c1ph3r856ea7f6}
```

## Lessons Learned

- Vigenère falls instantly to a known-plaintext crib: a single guessed word gives `key = cipher − plain`, and a repeating pattern in the result reveals the keyword and its length.
- Themed keywords (`FLAG`) and self-referential plaintext (a Vigenère history) are common CTF tells — guess the obvious keyword before reaching for Kasiski/frequency analysis.
- Preserve non-letters and advance the key only on letters, matching the encipherer's convention, so embedded digits/underscores in a flag line up correctly.
