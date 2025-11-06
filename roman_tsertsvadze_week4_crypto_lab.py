from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# --------------------------------------------
# STEP 1 — Create a text file
# --------------------------------------------
message = b"This is my Week 4 cryptography lab message."
with open("message.txt", "wb") as f:
    f.write(message)

# --------------------------------------------
# STEP 2 — Generate RSA Key Pair
# --------------------------------------------
key = RSA.generate(2048)
private_key = key.export_key()
public_key = key.publickey().export_key()

with open("private.pem", "wb") as f:
    f.write(private_key)
with open("public.pem", "wb") as f:
    f.write(public_key)

# --------------------------------------------
# STEP 3 — RSA Encryption (Public Key)
# --------------------------------------------
rsa_public = RSA.import_key(open("public.pem").read())
cipher_rsa_enc = PKCS1_OAEP.new(rsa_public)

with open("message.txt", "rb") as f:
    plaintext = f.read()

rsa_encrypted = cipher_rsa_enc.encrypt(plaintext)

with open("message_rsa_encrypted.bin", "wb") as f:
    f.write(rsa_encrypted)

# --------------------------------------------
# STEP 4 — RSA Decryption (Private Key)
# --------------------------------------------
rsa_private = RSA.import_key(open("private.pem").read())
cipher_rsa_dec = PKCS1_OAEP.new(rsa_private)

rsa_decrypted = cipher_rsa_dec.decrypt(rsa_encrypted)

with open("message_rsa_decrypted.txt", "wb") as f:
    f.write(rsa_decrypted)

# --------------------------------------------
# STEP 5 — AES-256 Encryption
# --------------------------------------------
aes_key = get_random_bytes(32)  # 256-bit key
aes_iv = get_random_bytes(16)   # 128-bit IV

with open("aes_key.bin", "wb") as f:
    f.write(aes_key)
with open("aes_iv.bin", "wb") as f:
    f.write(aes_iv)

cipher_aes_enc = AES.new(aes_key, AES.MODE_CBC, aes_iv)
aes_encrypted = cipher_aes_enc.encrypt(pad(plaintext, AES.block_size))

with open("message_aes_encrypted.bin", "wb") as f:
    f.write(aes_encrypted)

# --------------------------------------------
# STEP 6 — AES-256 Decryption
# --------------------------------------------
cipher_aes_dec = AES.new(aes_key, AES.MODE_CBC, aes_iv)
aes_decrypted = unpad(cipher_aes_dec.decrypt(aes_encrypted), AES.block_size)

with open("message_aes_decrypted.txt", "wb") as f:
    f.write(aes_decrypted)

# --------------------------------------------
# STEP 7 — RSA vs AES Comparison File
# --------------------------------------------
rsa_vs_aes_text = """RSA vs AES Comparison

RSA:
- Type: Asymmetric encryption (uses public/private key pair)
- Speed: Slow, computationally expensive
- Use case: Secure key exchange, digital signatures
- Strength: Based on integer factorization problem
- Key size: 2048–4096 bits

AES:
- Type: Symmetric encryption (same key for encryption and decryption)
- Speed: Very fast, efficient for large data
- Use case: Data-at-rest or data-in-transit encryption
- Strength: Based on substitution–permutation network
- Key size: 128, 192, or 256 bits

Performance Difference:
- AES encrypts large files much faster than RSA.
- RSA is mainly used to encrypt small data or share AES keys securely (hybrid encryption).
"""

with open("rsa_vs_aes.txt", "w") as f:
    f.write(rsa_vs_aes_text)

print("✅ All encryption and decryption tasks completed successfully!")


