import hashlib, os
salt = os.urandom(16)
digest = hashlib.pbkdf2_hmac('sha256', b'password', salt, 200000)
print(digest.hex())
