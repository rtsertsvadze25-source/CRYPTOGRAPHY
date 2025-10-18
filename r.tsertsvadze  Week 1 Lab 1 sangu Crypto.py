

import base64
import string


def caesar_shift(s: str, shift: int) -> str:
    out = []
    for ch in s:
        if ch.isupper():
            out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
        elif ch.islower():
            out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)

def caesar_bruteforce(ciphertext: str):
    """Return list of (shift, candidate) for all 0..25 shifts."""
    return [(shift, caesar_shift(ciphertext, shift)) for shift in range(26)]

# -------------------------
# XOR utilities
# -------------------------
def xor_repeating(key: bytes, data: bytes) -> bytes:
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

# -------------------------
# Task 1: Caesar full sentence
# -------------------------
cipher1 = "Hvs Eiwqy Pfckb Tcl Xiadg Cjsf Hvs Zonm Rcu."
print("=== Task 1: Caesar bruteforce ===")
for shift, candidate in caesar_bruteforce(cipher1):
    # print all candidates; look for readable English
    print(f"shift={shift:2d}: {candidate}")
print()

# We know the correct shift from output inspection; programmatically find likely English:
# naive detection: pick candidate that contains 'The' or spaces + vowels
candidates = caesar_bruteforce(cipher1)
best = [c for c in candidates if "The " in c[1] or "the " in c[1]]
if best:
    shift_best, text_best = best[0]
    print(f"Detected likely plaintext (shift={shift_best}):\n{text_best}")
else:
    # fallback: show the candidate with most vowels
    vowel_counts = [(shift, cand, sum(ch in 'aeiouAEIOU' for ch in cand)) for (shift,cand) in candidates]
    shift_best, text_best, _ = max(vowel_counts, key=lambda x:x[2])
    print(f"Fallback selection (shift={shift_best}):\n{text_best}")
print("\n")

# -------------------------
# Task 2: Caesar short word + anagram
# -------------------------
print("=== Task 2: short Caesar (mznxpz) ===")
cipher2 = "mznxpz"
for shift, candidate in caesar_bruteforce(cipher2):
    print(f"shift={shift:2d}: {candidate}")

# We see 'rescue' at shift 21
shift_found = 21
decrypted_word = caesar_shift(cipher2, shift_found)
print(f"\nDecrypted (shift={shift_found}): {decrypted_word}")

# Solve anagram: "rescue" -> "secure"
from itertools import permutations
word = decrypted_word.lower()
# We know the likely English word 'secure' from letters; show that mapping:
possible_passphrase = "secure"
if "".join(sorted(possible_passphrase)) == "".join(sorted(word)):
    print(f"Anagram solved: '{word}' -> passphrase: '{possible_passphrase}'")
else:
    # fallback: try permutations (only for short words)
    perms = set("".join(p) for p in permutations(word))
    english_like = [p for p in perms if p.isalpha()]  # naive; in practice use wordlist
    print("Permutations:", list(english_like)[:10])

print("\n")

# -------------------------
# Task 3: XOR decryption (base64 input)
# -------------------------
print("=== Task 3: XOR decryption ===")
b64_ct = "Jw0KBlIMAEUXHRdFKyoxVRENEgkPEBwCFkQ="
cipher_bytes = base64.b64decode(b64_ct)
print("Base64 decoded (hex):", cipher_bytes.hex())

key = b"secure"  # recovered passphrase from step 2
plaintext_bytes = xor_repeating(key, cipher_bytes)
try:
    plaintext = plaintext_bytes.decode('utf-8')
except UnicodeDecodeError:
    plaintext = plaintext_bytes.decode('utf-8', errors='replace')
print("XOR-decrypted plaintext:", plaintext)

# -------------------------
# End
# -------------------------